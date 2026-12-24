//! The crate's tests. A local server is reached past the address rule
//! through the test seam alone (`Proxy::bind_for_test`: a resolver, a judge
//! and limits of the test's), which no other build has. The judge a test
//! gives is the real rule with named exemptions, so everything else is
//! still refused by it.

use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::task::JoinHandle;

use hostside_addr::{self as address, AddressReason, Prefix};
use crate::proxy::{Hooks, Limits};
use crate::{Counters, NameCounters, Policy, Proxy, Rules, NAMES_MAX, OTHERS};

/// Removes what earlier runs of this helper left in the temp dir: a directory
/// named exactly `{prefix}<pid>-<n>` whose pid is no longer a running process.
/// Anything else, and anything of a live pid (this one included), stays.
/// Without procfs (another OS, a stripped container) every pid would look dead,
/// so then nothing is swept.
fn sweep_dead_runs(prefix: &str) {
    if !std::path::Path::new("/proc/self").exists() {
        return;
    }
    let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) else { return };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(rest) = name.to_str().and_then(|n| n.strip_prefix(prefix)) else { continue };
        let Some((pid, n)) = rest.split_once('-') else { continue };
        let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        if !digits(pid) || !digits(n) || std::path::Path::new("/proc").join(pid).exists() {
            continue;
        }
        let _ = std::fs::remove_dir_all(entry.path());
    }
}

/// A fresh directory under the temp dir, per use.
pub(crate) fn temp_dir(tag: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    static SWEEP: std::sync::Once = std::sync::Once::new();
    // Not every test removes its directory; a run clears what earlier runs left.
    SWEEP.call_once(|| sweep_dead_runs("hostside-proxy-proxy-"));
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("hostside-proxy-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The limits a test runs with: short enough to be tried.
fn short_limits() -> Limits {
    Limits { handshake: Duration::from_millis(600), lookup: Duration::from_millis(300), connect: Duration::from_millis(300), tls_first: Duration::from_millis(400) }
}

const NAMES: [&str; 9] = ["echo.com", "err.com", "none.com", "slow.com", "private.com", "loop.com", "closed.com", "far.com", "hold.com"];

/// A loopback port nothing listens on, for as long as the value lives. A
/// connection to it is refused, and no socket that takes any port is given
/// this one meanwhile. (A listener bound to port 0 and dropped frees its port at once
/// for the next binder, which under `cargo test` is now and then another
/// test's server, and the connection meant to be refused is answered by it.)
/// So a test keeps its `ClosedPort` for as long as it uses the port.
///
/// On Linux it is a socket bound and never listening: the port of a
/// connection's near end is given to other connections too, and one to that
/// very port is now and then connected to itself. On a Mac it is the near end
/// of a connection: what is sent to a socket that is bound and does not listen
/// is not answered at all there. (`outbound.rs` of the gateway has the same
/// two, and a test of them.)
#[cfg(target_os = "linux")]
struct ClosedPort {
    near: tokio::net::TcpSocket,
}
#[cfg(not(target_os = "linux"))]
struct ClosedPort {
    near: std::net::TcpStream,
    _far: std::net::TcpListener,
}

impl ClosedPort {
    #[cfg(target_os = "linux")]
    fn new() -> ClosedPort {
        let near = tokio::net::TcpSocket::new_v4().unwrap();
        near.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
        ClosedPort { near }
    }

    #[cfg(not(target_os = "linux"))]
    fn new() -> ClosedPort {
        let far = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let near = std::net::TcpStream::connect(far.local_addr().unwrap()).unwrap();
        ClosedPort { near, _far: far }
    }

    fn port(&self) -> u16 {
        self.near.local_addr().unwrap().port()
    }
}

/// A loopback port nothing listens on. See [`ClosedPort`]: the value must
/// outlive the port's use.
fn closed_port() -> ClosedPort {
    ClosedPort::new()
}

/// What a local server does with a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Behaviour {
    /// Echoes what it reads until the end of its read side, then closes.
    Echo,
    /// Reads `n` bytes, then resets the connection.
    ResetAfter(usize),
    /// Writes without end until the write fails.
    Flood,
    /// Reads nothing, writes nothing.
    Silent,
}

/// A local TCP server on loopback.
struct Server {
    port: u16,
    connections: Arc<AtomicU64>,
    /// The error kinds its reads ended with.
    read_errors: Arc<Mutex<Vec<io::ErrorKind>>>,
    /// The bytes its floods wrote, so far.
    written: Arc<AtomicU64>,
    /// The bytes an echo connection read, so far.
    received: Arc<AtomicU64>,
    task: JoinHandle<()>,
}

impl Server {
    async fn start(behaviour: Behaviour) -> Server {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let connections = Arc::new(AtomicU64::new(0));
        let read_errors = Arc::new(Mutex::new(Vec::new()));
        let written = Arc::new(AtomicU64::new(0));
        let received = Arc::new(AtomicU64::new(0));
        let (c, e, w, r) = (connections.clone(), read_errors.clone(), written.clone(), received.clone());
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else { continue };
                c.fetch_add(1, Ordering::SeqCst);
                let (e, w, r) = (e.clone(), w.clone(), r.clone());
                tokio::spawn(async move {
                    let _ = serve_connection(stream, behaviour, e, w, r).await;
                });
            }
        });
        Server { port, connections, read_errors, written, received, task }
    }

    fn seen_reset(&self) -> bool {
        self.read_errors.lock().unwrap().contains(&io::ErrorKind::ConnectionReset)
    }

    fn resets(&self) -> usize {
        self.read_errors.lock().unwrap().iter().filter(|k| **k == io::ErrorKind::ConnectionReset).count()
    }
}

async fn serve_connection(mut stream: TcpStream, behaviour: Behaviour, read_errors: Arc<Mutex<Vec<io::ErrorKind>>>, written: Arc<AtomicU64>, received: Arc<AtomicU64>) -> io::Result<()> {
    match behaviour {
        Behaviour::Echo => {
            let (mut r, mut w) = stream.into_split();
            let mut buf = vec![0u8; 64 << 10];
            loop {
                let n = match r.read(&mut buf).await {
                    Ok(0) => break Ok(()),
                    Ok(n) => n,
                    Err(e) => {
                        read_errors.lock().unwrap().push(e.kind());
                        break Err(e);
                    }
                };
                received.fetch_add(n as u64, Ordering::SeqCst);
                if let Err(e) = w.write_all(&buf[..n]).await {
                    break Err(e);
                }
            }
        }
        Behaviour::ResetAfter(n) => {
            let mut buf = vec![0u8; n];
            stream.read_exact(&mut buf).await?;
            reset(&stream);
            drop(stream);
            Ok(())
        }
        Behaviour::Flood => {
            let mut stream = stream;
            let chunk: Vec<u8> = (0..64 << 10).map(|i| (i % 251) as u8).collect();
            loop {
                if stream.write_all(&chunk).await.is_err() {
                    return Ok(());
                }
                written.fetch_add(chunk.len() as u64, Ordering::Relaxed);
            }
        }
        Behaviour::Silent => {
            // Holds the connection until the peer ends it.
            let mut byte = [0u8; 1];
            let _ = stream.read(&mut byte).await;
            Ok(())
        }
    }
}

/// Closes a socket, when dropped, as a reset.
fn reset(socket: &TcpStream) {
    // SAFETY: `setsockopt` on a live socket with a pointer to a whole value.
    unsafe {
        let linger = libc::linger { l_onoff: 1, l_linger: 0 };
        let _ = libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            &linger as *const libc::linger as *const libc::c_void,
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        );
    }
}

/// The judge a test gives: the real rule, with loopback allowed (the local
/// server's addresses) and whatever else the test names.
fn judge_allowing(extra: &'static [&'static str]) -> impl Fn(&[IpAddr], &[Prefix]) -> Result<Vec<IpAddr>, AddressReason> {
    move |answers: &[IpAddr], own: &[Prefix]| {
        let judged: Vec<IpAddr> = answers
            .iter()
            .copied()
            .filter(|ip| !ip.is_loopback() && !extra.iter().any(|text| text.parse::<IpAddr>() == Ok(*ip)))
            .collect();
        address::judge_lookup(&judged, own)?;
        Ok(answers.to_vec())
    }
}

use crate::proxy::Resolve;

/// The names the test resolver was asked for, as the proxy asks (dotted).
#[derive(Clone, Default)]
struct Asked(Arc<Mutex<Vec<String>>>);

/// The test resolver: by name, the echo server's loopback (the port is the
/// request's own), a closed port's, or what the name says.
fn resolver() -> (Resolve, Asked) {
    let asked = Asked::default();
    let record = asked.0.clone();
    let resolve: Resolve = Arc::new(move |dotted: &str| {
        record.lock().unwrap().push(dotted.to_string());
        Ok(match dotted {
            "err.com." => return Err(io::Error::other("a test's failure")),
            "none.com." => vec![],
            "slow.com." => {
                std::thread::sleep(Duration::from_millis(2000));
                vec![]
            }
            "private.com." => vec!["10.0.0.1".parse().unwrap()],
            "far.com." => vec!["192.0.2.1".parse().unwrap()],
            _ => vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        })
    });
    (resolve, asked)
}

/// A proxy on a fresh socket, with a local server.
struct Harness {
    proxy: Proxy,
    path: PathBuf,
    server: Server,
    asked: Asked,
}

impl Harness {
    async fn start(behaviour: Behaviour, policy: Policy, resolve: Resolve, extra: &'static [&'static str]) -> Harness {
        Harness::start_with(behaviour, policy, resolve, extra, Rules::default()).await
    }

    async fn start_with(behaviour: Behaviour, mut policy: Policy, resolve: Resolve, extra: &'static [&'static str], rules: Rules) -> Harness {
        let path = temp_dir("proxy").join("v.sock_1080");
        let server = Server::start(behaviour).await;
        // The server's port is on the policy's.
        policy.ports.push(server.port);
        let asked = Asked::default();
        let hooks = Hooks { resolve, judge: Arc::new(judge_allowing(extra)), limits: short_limits() };
        let proxy = Proxy::bind_for_test(&path, policy, rules, hooks).await.unwrap();
        Harness { proxy, path, server, asked }
    }

    /// The echo server, the policy with every test name on it, the test
    /// resolver, loopback alone allowed.
    async fn echo(ports: Vec<u16>) -> Harness {
        let (resolve, asked) = resolver();
        let mut h = Harness::start(Behaviour::Echo, policy(ports), resolve, &[]).await;
        h.asked = asked;
        h
    }

    async fn shutdown(self) {
        self.proxy.shutdown().await;
        self.server.task.abort();
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn policy(ports: Vec<u16>) -> Policy {
    Policy { names: NAMES.iter().map(|n| n.to_string()).collect(), ports, any_name: false }
}

// ---------------------------------------------------------------- the guest

async fn connect(path: &Path) -> UnixStream {
    UnixStream::connect(path).await.unwrap()
}

/// The greeting, method 0; its reply.
async fn greet(s: &mut UnixStream) -> [u8; 2] {
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut reply = [0u8; 2];
    s.read_exact(&mut reply).await.unwrap();
    reply
}

/// The request as the bridge writes it: `CONNECT` to a name; the reply's
/// code.
async fn ask(s: &mut UnixStream, name: &str, port: u16) -> u8 {
    assert_eq!(greet(s).await, [5, 0]);
    let mut request = Vec::with_capacity(7 + name.len());
    request.extend_from_slice(&[5, 1, 0, 3, name.len() as u8]);
    request.extend_from_slice(name.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    s.write_all(&request).await.unwrap();
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply).await.unwrap();
    reply[1]
}

/// A granted tunnel, as the bridge would hold one.
async fn granted(h: &Harness, name: &str) -> UnixStream {
    let mut s = connect(&h.path).await;
    let code = ask(&mut s, name, h.server.port).await;
    assert_eq!(code, 0, "granted");
    s
}

async fn send_frame(s: &mut UnixStream, ty: u8, payload: &[u8]) {
    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32 + 1).to_be_bytes());
    frame.push(ty);
    frame.extend_from_slice(payload);
    s.write_all(&frame).await.unwrap();
}

/// The next frame, or `None` when the connection ended.
async fn recv_frame(s: &mut UnixStream) -> Option<(u8, Vec<u8>)> {
    let mut head = [0u8; 5];
    match s.read_exact(&mut head).await {
        Ok(_) => {}
        Err(_) => return None,
    }
    let len = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
    assert!(len >= 1, "a length of {len}");
    let mut payload = vec![0u8; len as usize - 1];
    s.read_exact(&mut payload).await.unwrap();
    Some((head[4], payload))
}

/// Whether the peer ended the connection.
async fn closed(s: &mut UnixStream) -> bool {
    let mut byte = [0u8; 1];
    matches!(s.read(&mut byte).await, Ok(0) | Err(_))
}

async fn until(what: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !what() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("in time");
}

fn refused(counters: &Counters, word: &str) -> u64 {
    counters.refused.get(word).copied().unwrap_or(0)
}

// ------------------------------------------------------------------ tests

/// Steps 1 to 5 and their replies and words: everything a handshake can be
/// refused by but the policy's change and the cap.
#[tokio::test]
async fn the_handshake_and_every_reply_code() {
    let holder = closed_port();
    let closed_port = holder.port();
    let ports = vec![443, closed_port];
    let h = Harness::echo(ports.clone()).await;
    let path = &h.path;
    let echo_port = h.server.port;
    let mut ten = [0u8; 10];
    let mut two = [0u8; 2];

    // 1. The greeting: `05 ff`, and closed.
    for greeting in [&[5u8, 1, 2][..], &[4, 1, 0], &[5, 0]] {
        let mut s = connect(path).await;
        s.write_all(greeting).await.unwrap();
        s.read_exact(&mut two).await.unwrap();
        assert_eq!(two, [5, 0xff], "{greeting:?}");
        let mut extra = [0u8; 8];
        let left = s.read(&mut extra).await;
        assert!(matches!(left, Ok(0) | Err(_)), "closed after {greeting:?}: {left:?}");
    }
    let mut s = connect(path).await;
    assert_eq!(greet(&mut s).await, [5, 0], "method 0 offered");
    s.write_all(&[4, 1, 0, 3, 1, b'a', 0, 80]).await.unwrap();
    s.read_exact(&mut ten).await.unwrap();
    assert_eq!(ten, [5, 1, 0, 1, 0, 0, 0, 0, 0, 0], "a request that is not SOCKS5's: 01, the bound address zero");
    assert!(closed(&mut s).await, "closed with nothing unread: no reset");
    let mut s = connect(path).await;
    assert_eq!(greet(&mut s).await, [5, 0]);
    s.write_all(&[5, 1, 7, 3, 1, b'a', 0, 80]).await.unwrap();
    s.read_exact(&mut ten).await.unwrap();
    assert_eq!(ten, [5, 1, 0, 1, 0, 0, 0, 0, 0, 0], "a reserved byte that is not zero: 01");
    assert!(closed(&mut s).await);

    // 2. The request: the command, the address type.
    let mut s = connect(path).await;
    assert_eq!(greet(&mut s).await, [5, 0]);
    s.write_all(&[5, 2, 0, 3, 8, b'e', b'c', b'h', b'o', b'.', b'c', b'o', b'm', 0, 80]).await.unwrap();
    s.read_exact(&mut ten).await.unwrap();
    assert_eq!(ten, [5, 0x07, 0, 1, 0, 0, 0, 0, 0, 0], "BIND");
    assert!(closed(&mut s).await);
    for atyp in [1u8, 4, 9] {
        let mut s = connect(path).await;
        assert_eq!(greet(&mut s).await, [5, 0]);
        let mut request = vec![5, 1, 0, atyp];
        match atyp {
            1 => request.extend_from_slice(&[127, 0, 0, 1, 0, 80]),
            4 => {
                request.extend_from_slice(&[0u8; 16]);
                request.extend_from_slice(&[0, 80]);
            }
            _ => request.extend_from_slice(&[0, 80]),
        }
        s.write_all(&request).await.unwrap();
        s.read_exact(&mut ten).await.unwrap();
        assert_eq!(ten, [5, 0x08, 0, 1, 0, 0, 0, 0, 0, 0], "address type {atyp}");
        assert!(closed(&mut s).await);
    }

    // The name: not a hostname, or a literal.
    let bad_names: [&[u8]; 9] = [b"1.2.3.4", b"example", b".x.com", b"a..b", b"EXAMPLE..com", b"[::1]", b"-a.com", b"a-.com", b"a_b.com"];
    for name in bad_names {
        let mut s = connect(path).await;
        assert_eq!(ask(&mut s, std::str::from_utf8(name).unwrap(), 443).await, 0x02, "{name:?}");
        assert!(closed(&mut s).await);
    }
    for name in [&b""[..], &vec![b'a'; 254][..]] {
        let mut s = connect(path).await;
        assert_eq!(greet(&mut s).await, [5, 0]);
        let mut request = vec![5, 1, 0, 3, name.len() as u8];
        request.extend_from_slice(name);
        request.extend_from_slice(&443u16.to_be_bytes());
        s.write_all(&request).await.unwrap();
        s.read_exact(&mut ten).await.unwrap();
        assert_eq!(ten[1], 0x02, "a name of {} bytes", name.len());
        assert!(closed(&mut s).await);
    }

    // 3. The policy: the name, then the port.
    let mut s = connect(path).await;
    assert_eq!(ask(&mut s, "other.com", 443).await, 0x02, "not on the list");
    assert!(closed(&mut s).await);
    let mut s = connect(path).await;
    assert_eq!(ask(&mut s, "echo.com", 80).await, 0x02, "the port");
    assert!(closed(&mut s).await);
    let mut s = connect(path).await;
    assert_eq!(ask(&mut s, "other.com", 80).await, 0x02, "the name first");
    assert!(closed(&mut s).await);
    assert!(!h.asked.0.lock().unwrap().iter().any(|n| n == "other.com."), "a name refused by the policy never reaches the resolver");

    // 4. The lookup.
    let mut s = connect(path).await;
    assert_eq!(ask(&mut s, "err.com", 443).await, 0x04, "the resolver failed");
    assert!(closed(&mut s).await);
    let mut s = connect(path).await;
    assert_eq!(ask(&mut s, "none.com", 443).await, 0x04, "no answers");
    assert!(closed(&mut s).await);
    let t0 = Instant::now();
    let mut s = connect(path).await;
    assert_eq!(ask(&mut s, "slow.com", 443).await, 0x04, "the lookup's limit");
    assert!(t0.elapsed() < Duration::from_millis(1500), "gave up at the limit: {:?}", t0.elapsed());
    assert!(closed(&mut s).await);
    let mut s = connect(path).await;
    assert_eq!(ask(&mut s, "private.com", 443).await, 0x02, "an answer the rule refuses");
    assert!(closed(&mut s).await);
    assert_eq!(h.server.connections.load(Ordering::SeqCst), 0, "nothing was connected to");

    // 5. The connection.
    let mut s = connect(path).await;
    assert_eq!(ask(&mut s, "closed.com", closed_port).await, 0x05, "refused by the far end");
    assert!(closed(&mut s).await);
    let mut s = connect(path).await;
    assert_eq!(ask(&mut s, "far.com", 443).await, 0x02, "192.0.2.1 is documentation space: the rule refuses it");
    assert!(closed(&mut s).await);

    // The handshake's limit: a connection that says nothing is dropped.
    let t0 = Instant::now();
    let mut s = connect(path).await;
    s.read_exact(&mut ten).await.unwrap();
    assert_eq!(ten, [5, 4, 0, 1, 0, 0, 0, 0, 0, 0], "04 at the handshake's limit");
    assert!(closed(&mut s).await);
    assert!(t0.elapsed() >= Duration::from_millis(500), "{:?}", t0.elapsed());
    let mut s = connect(path).await;
    s.write_all(&[5, 1]).await.unwrap();
    s.read_exact(&mut ten).await.unwrap();
    assert_eq!(ten[1], 0x04, "cut inside its greeting: the same");
    assert!(closed(&mut s).await);

    // A connection the guest closes before its reply: counted nowhere but
    // `tunnels_open`.
    drop(connect(path).await);

    // The grant: lower-case and the trailing dot are the same name; the
    // bound address is zero.
    let mut s = connect(path).await;
    assert_eq!(greet(&mut s).await, [5, 0]);
    s.write_all(&[5, 1, 0, 3, 9, b'E', b'C', b'H', b'O', b'.', b'c', b'o', b'm', b'.']).await.unwrap();
    s.write_all(&echo_port.to_be_bytes()).await.unwrap();
    s.read_exact(&mut ten).await.unwrap();
    assert_eq!(ten, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0], "granted, the bound address zero");
    drop(s);

    until(|| h.proxy.counters().tunnels_open == 33).await;
    let counters = h.proxy.counters();
    assert_eq!(counters.tunnels_open, 33);
    assert_eq!(counters.granted, 1);
    let words: Vec<(&str, u64)> = counters.refused.iter().map(|(w, n)| (*w, *n)).collect();
    assert_eq!(
        words,
        vec![
            ("address_rule", 2),
            ("address_type", 3),
            ("bad_name", 11),
            ("command", 1),
            ("greeting", 5),
            ("handshake_timeout", 2),
            ("lookup_timeout", 1),
            ("no_answer", 2),
            ("not_allowed", 2),
            ("port", 1),
            ("refused", 1),
        ]
    );
    assert_eq!(refused(&counters, "unreachable"), 0);
    assert_eq!(refused(&counters, "far.com"), 0, "never a name");
    h.shutdown().await;
}

/// `far.com` is refused by the rule (192.0.2.0/24 is documentation space):
/// the test above lets the rule speak. With the address allowed by the
/// test's judge, the connection to it is `unreachable`.
#[tokio::test]
async fn an_unreachable_outside_is_04() {
    let h = Harness::start(Behaviour::Echo, policy(vec![443]), resolver().0, &["192.0.2.1"]).await;
    let mut s = connect(&h.path).await;
    assert_eq!(ask(&mut s, "far.com", 443).await, 0x04);
    assert!(closed(&mut s).await);
    let counters = h.proxy.counters();
    assert_eq!(refused(&counters, "unreachable"), 1);
    assert_eq!(refused(&counters, "address_rule"), 0);
    h.shutdown().await;
}

/// `any_name`: a name off the list passes step 3 and is judged by its
/// answers alone.
#[tokio::test]
async fn any_name_passes_any_name_to_the_rule() {
    let holder = closed_port();
    let closed_port = holder.port();
    let policy = Policy { names: vec![], ports: vec![closed_port], any_name: true };
    let h = Harness::start(Behaviour::Echo, policy, resolver().0, &[]).await;
    let mut s = connect(&h.path).await;
    // `private.com` is not on any list: the rule refuses its answer.
    assert_eq!(ask(&mut s, "private.com", closed_port).await, 0x02);
    assert!(closed(&mut s).await);
    // `closed.com` passes the rule (loopback, allowed by the test) and is refused by the far end.
    let mut s = connect(&h.path).await;
    assert_eq!(ask(&mut s, "closed.com", closed_port).await, 0x05);
    let counters = h.proxy.counters();
    assert_eq!(refused(&counters, "not_allowed"), 0);
    assert_eq!(refused(&counters, "address_rule"), 1);
    assert_eq!(refused(&counters, "refused"), 1);
    h.shutdown().await;
}

/// A full tunnel over a real `UnixStream` to a local TCP echo server: data
/// both ways, more than a frame's worth, then the guest's fin, the
/// outside's own end as a fin to the guest, and the bytes counted.
#[tokio::test]
async fn a_tunnel_to_a_local_echo_server_with_fin_each_way() {
    let h = Harness::echo(vec![]).await;
    let port = h.server.port;
    let mut s = connect(&h.path).await;
    assert_eq!(ask(&mut s, "echo.com", port).await, 0x00);
    send_frame(&mut s, 0x00, b"over the bridge\n").await;
    assert_eq!(recv_frame(&mut s).await, Some((0x00, b"over the bridge\n".to_vec())));
    send_frame(&mut s, 0x00, b"").await;
    // 200 000 bytes in frames of at most 64 KiB, echoed as the bytes come back.
    let big: Vec<u8> = (0..200_000u32).map(|i| (i % 256) as u8).collect();
    let mut sent = 0;
    while sent < big.len() {
        let n = (big.len() - sent).min(64 << 10);
        send_frame(&mut s, 0x00, &big[sent..sent + n]).await;
        sent += n;
    }
    let mut back = Vec::new();
    while back.len() < big.len() {
        let (ty, payload) = recv_frame(&mut s).await.expect("a frame");
        assert_eq!(ty, 0x00);
        assert!(payload.len() <= 64 << 10, "a frame of at most 64 KiB");
        back.extend_from_slice(&payload);
    }
    assert_eq!(back, big);
    // The guest's fin: the outside's write side is shut, the echo server
    // ends, and its end comes back as a fin.
    send_frame(&mut s, 0x01, b"").await;
    let (ty, payload) = recv_frame(&mut s).await.expect("the outside's fin");
    assert_eq!((ty, payload.as_slice()), (0x01, b"".as_slice()));
    assert!(closed(&mut s).await, "both fins: the tunnel ends");
    until(|| h.proxy.counters().granted == 1).await;
    let counters = h.proxy.counters();
    assert_eq!(counters.egress_bytes, 16 + 200_000);
    assert_eq!(counters.ingress_bytes, 16 + 200_000);
    assert!(counters.refused.is_empty(), "{:?}", counters.refused);
    h.shutdown().await;
}

/// `rst` each way: the guest's drops the outside as a reset and closes the
/// guest's connection with no frame; the outside's reset is an `rst` to the
/// guest, then the close.
#[tokio::test]
async fn rst_each_way() {
    // The guest's.
    let h = Harness::echo(vec![]).await;
    let mut s = granted(&h, "echo.com").await;
    send_frame(&mut s, 0x00, b"x").await;
    assert_eq!(recv_frame(&mut s).await, Some((0x00, b"x".to_vec())));
    send_frame(&mut s, 0x02, b"").await;
    assert_eq!(recv_frame(&mut s).await, None, "no frame back, just the close");
    until(|| h.server.seen_reset()).await;
    assert!(h.proxy.counters().refused.is_empty());
    h.shutdown().await;

    // The outside's.
    let path = temp_dir("proxy").join("v.sock_1080");
    let server = Server::start(Behaviour::ResetAfter(1)).await;
    let (resolve, _) = resolver();
    let hooks = Hooks { resolve, judge: Arc::new(judge_allowing(&[])), limits: short_limits() };
    let proxy = Proxy::bind_for_test(&path, policy(vec![server.port]), Rules::default(), hooks).await.unwrap();
    let mut s = connect(&path).await;
    assert_eq!(ask(&mut s, "echo.com", server.port).await, 0x00);
    send_frame(&mut s, 0x00, b"x").await;
    assert_eq!(recv_frame(&mut s).await, Some((0x02, vec![])), "the rst, once");
    assert!(closed(&mut s).await, "then the close, no second rst");
    proxy.shutdown().await;
    server.task.abort();
}

/// Frames that are not the tunnel's: the header is judged before any
/// payload is read, and each is an `rst` to the guest and the outside
/// dropped.
#[tokio::test]
async fn bad_frames() {
    let h = Harness::echo(vec![]).await;
    let case = |len: u32, rest: &[u8]| {
        let mut bytes = len.to_be_bytes().to_vec();
        bytes.extend_from_slice(rest);
        bytes
    };
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (case(0, &[0]), "a length of zero"),
        // 64 KiB of payload is the most; this says one byte more, and no payload follows: judged on the header.
        (case((64 << 10) + 2, &[0]), "a length over 64 KiB of data: the payload is never read"),
        (case(2, &[1]), "a fin with a payload"),
        (case(3, &[2, 9]), "an rst with a payload"),
        (case(1, &[3]), "a type unknown"),
        (case(1, &[0xff]), "another type unknown"),
        ([case(1, &[1]), case(1, &[0])].concat(), "a fin, then a data frame after it"),
        ([case(1, &[1]), case(1, &[1])].concat(), "a fin twice"),
    ];
    let before = h.server.connections.load(Ordering::SeqCst);
    for (bytes, why) in &cases {
        let mut s = granted(&h, "echo.com").await;
        s.write_all(bytes.as_slice()).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(5), recv_frame(&mut s)).await.expect(why).expect(why);
        assert_eq!(got, (0x02, vec![]), "{why}");
        assert!(closed(&mut s).await, "{why}");
    }
    let counters = h.proxy.counters();
    assert_eq!(refused(&counters, "bad_frame"), cases.len() as u64);
    assert_eq!(counters.granted, cases.len() as u64);
    // The outside was dropped each time, as a reset: the echo server saw
    // them, but for the two that came after the guest's fin, whose echo
    // server had already seen the outside's own end and closed.
    tokio::time::timeout(Duration::from_secs(5), until(|| h.server.resets() >= cases.len() - 2)).await.expect("the drops");
    // A Mac may show one of those two as a reset as well.
    #[cfg(not(target_os = "macos"))]
    assert_eq!(h.server.resets(), cases.len() - 2);
    assert_eq!(h.server.connections.load(Ordering::SeqCst), before + cases.len() as u64);
    h.shutdown().await;
}

/// Backpressure: a guest that stops reading does not make the proxy buffer
/// without bound, in either direction; the tunnel still carries everything
/// once the guest goes on.
#[tokio::test]
async fn backpressure() {
    const KIB: u64 = 1024;
    const MIB: u64 = KIB * 1024;
    // The outside's way: the server floods; the guest reads nothing.
    let path = temp_dir("proxy").join("v.sock_1080");
    let server = Server::start(Behaviour::Flood).await;
    let (resolve, _) = resolver();
    let hooks = Hooks { resolve, judge: Arc::new(judge_allowing(&[])), limits: short_limits() };
    let proxy = Proxy::bind_for_test(&path, policy(vec![server.port]), Rules::default(), hooks).await.unwrap();
    let mut s = connect(&path).await;
    assert_eq!(ask(&mut s, "echo.com", server.port).await, 0x00);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let stalled = server.written.load(Ordering::SeqCst);
    // The kernel's socket buffers each way, and one frame held here: a
    // flood unheld would be gigabytes in that time on loopback.
    eprintln!("backpressure: the server wrote {stalled} bytes in 1.5 s while the guest read nothing");
    assert!(stalled < 16 * MIB, "the server wrote {stalled} bytes while the guest read nothing");
    // The guest goes on reading: the bytes come, in order, and the server goes on.
    let mut got = 0usize;
    while got < 2 * MIB as usize {
        let (ty, payload) = recv_frame(&mut s).await.expect("a frame");
        assert_eq!(ty, 0x00);
        for byte in payload {
            // The server's chunks restart their pattern every 64 KiB; the
            // proxy's frames do not line up with them.
            assert_eq!(byte, ((got % (64 << 10)) % 251) as u8, "in order at {got}");
            got += 1;
        }
    }
    assert!(server.written.load(Ordering::SeqCst) > stalled);
    drop(s);
    proxy.shutdown().await;
    server.task.abort();

    // The guest's way: the server reads nothing; the guest writes without end.
    let path = temp_dir("proxy").join("v.sock_1080");
    let server = Server::start(Behaviour::Silent).await;
    let (resolve, _) = resolver();
    let hooks = Hooks { resolve, judge: Arc::new(judge_allowing(&[])), limits: short_limits() };
    let proxy = Proxy::bind_for_test(&path, policy(vec![server.port]), Rules::default(), hooks).await.unwrap();
    let mut s = connect(&path).await;
    assert_eq!(ask(&mut s, "echo.com", server.port).await, 0x00);
    let writer = {
        let mut w = dup_unix(&s);
        let written = Arc::new(AtomicU64::new(0));
        let count = written.clone();
        let task = tokio::spawn(async move {
            let frame: Vec<u8> = {
                let mut f = ((64u32 << 10) + 1).to_be_bytes().to_vec();
                f.push(0);
                f.extend([0xAB; 64 << 10]);
                f
            };
            loop {
                if w.write_all(&frame).await.is_err() {
                    return;
                }
                count.fetch_add(64 << 10, Ordering::Relaxed);
            }
        });
        (task, written)
    };
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let stalled = writer.1.load(Ordering::SeqCst);
    eprintln!("backpressure: the guest wrote {stalled} bytes in 1.5 s while the outside read nothing");
    assert!(stalled < 16 * MIB, "the guest wrote {stalled} bytes while the outside read nothing");
    writer.0.abort();
    assert!(proxy.counters().egress_bytes <= stalled, "only what was carried is counted");
    drop(s);
    proxy.shutdown().await;
    server.task.abort();
}

fn dup_unix(s: &UnixStream) -> UnixStream {
    use std::os::fd::AsFd;
    UnixStream::from_std(std::os::unix::net::UnixStream::from(s.as_fd().try_clone_to_owned().unwrap())).unwrap()
}

/// A swap of the policy closes a tunnel that no longer passes (an `rst`,
/// the outside dropped) and leaves one that does.
#[tokio::test]
async fn set_policy_closes_a_live_tunnel_and_leaves_a_passing_one() {
    let h = Harness::echo(vec![]).await;
    let mut kept = granted(&h, "loop.com").await;
    let mut closed_tunnel = granted(&h, "echo.com").await;
    until(|| h.server.connections.load(Ordering::SeqCst) == 2).await;
    let port = h.server.port;
    h.proxy.set_policy(Policy { names: vec!["LOOP.com".into()], ports: vec![port], any_name: false });
    assert_eq!(recv_frame(&mut closed_tunnel).await, Some((0x02, vec![])), "the rst");
    assert!(closed(&mut closed_tunnel).await);
    // The other goes on.
    send_frame(&mut kept, 0x00, b"still here").await;
    assert_eq!(recv_frame(&mut kept).await, Some((0x00, b"still here".to_vec())));
    until(|| h.server.seen_reset()).await;
    let counters = h.proxy.counters();
    assert_eq!(refused(&counters, "policy_changed"), 1);
    // A swap that changes nothing closes nothing.
    h.proxy.set_policy(Policy { names: vec!["loop.com".into()], ports: vec![port], any_name: true });
    send_frame(&mut kept, 0x00, b"and here").await;
    assert_eq!(recv_frame(&mut kept).await, Some((0x00, b"and here".to_vec())));
    assert_eq!(refused(&h.proxy.counters(), "policy_changed"), 1);
    h.shutdown().await;
}

/// A wildcard entry in the policy: a name under the suffix is granted and
/// stays granted over a swap that keeps it, one that loses it is closed,
/// and the suffix itself and its neighbours are not on it.
#[tokio::test]
async fn a_wildcard_entry_matches_under_its_suffix() {
    let holder = closed_port();
    let h = Harness::echo(vec![holder.port()]).await;
    // Start on the exact name only, then swap to the wildcard.
    h.proxy.set_policy(Policy { names: vec!["a.example.org".into()], ports: vec![h.server.port], any_name: false });
    let mut kept = granted(&h, "a.example.org").await;
    // Under the wildcard, the same tunnel still passes.
    h.proxy.set_policy(Policy { names: vec!["*.example.org".into()], ports: vec![h.server.port], any_name: false });
    send_frame(&mut kept, 0x00, b"kept").await;
    assert_eq!(recv_frame(&mut kept).await, Some((0x00, b"kept".to_vec())));
    // A deeper name is granted under the wildcard.
    let mut deeper = granted(&h, "a.b.example.org").await;
    send_frame(&mut deeper, 0x00, b"deeper").await;
    assert_eq!(recv_frame(&mut deeper).await, Some((0x00, b"deeper".to_vec())));
    // A swap off the wildcard closes both.
    h.proxy.set_policy(Policy { names: vec!["*.other.org".into()], ports: vec![h.server.port], any_name: false });
    assert_eq!(recv_frame(&mut kept).await, Some((0x02, vec![])), "the rst");
    assert!(closed(&mut kept).await);
    assert_eq!(recv_frame(&mut deeper).await, Some((0x02, vec![])), "the rst");
    assert!(closed(&mut deeper).await);
    assert_eq!(refused(&h.proxy.counters(), "policy_changed"), 2);
    // The suffix itself is never under the wildcard.
    let mut s = connect(&h.path).await;
    assert_eq!(ask(&mut s, "example.org", h.server.port).await, 0x02);
    assert!(closed(&mut s).await);
    // Nor a name merely ending with its letters.
    let mut s = connect(&h.path).await;
    assert_eq!(ask(&mut s, "evilexample.org", h.server.port).await, 0x02);
    assert!(closed(&mut s).await);
    assert!(!h.asked.0.lock().unwrap().iter().any(|n| n == "example.org." || n == "evilexample.org."), "never reached the resolver");
    h.shutdown().await;
}

/// A swap under a connection in its handshake: judged again before its
/// reply, and nothing is connected to.
/// A swap under a connection in its handshake: judged again before its
/// reply, and nothing is connected to.
#[tokio::test]
async fn set_policy_fails_a_connection_in_its_handshake() {
    let path = temp_dir("proxy").join("v.sock_1080");
    let server = Server::start(Behaviour::Echo).await;
    // The lookup is held until the test lets it go. It runs on a blocking
    // thread, so it may wait on a condition variable there; the test's side
    // never blocks the runtime.
    let entered = Arc::new(tokio::sync::Notify::new());
    let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let (entered_in, gate_in) = (entered.clone(), gate.clone());
    let resolve: Resolve = Arc::new(move |dotted: &str| {
        assert_eq!(dotted, "hold.com.");
        entered_in.notify_one();
        let (lock, released) = &*gate_in;
        let mut open = lock.lock().unwrap();
        while !*open {
            open = released.wait(open).unwrap();
        }
        *open = false;
        Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
    });
    let hooks = Hooks { resolve, judge: Arc::new(judge_allowing(&[])), limits: Limits::default() };
    let port = server.port;
    let proxy = Proxy::bind_for_test(&path, policy(vec![port]), Rules::default(), hooks).await.unwrap();
    let ask_hold = || {
        let path = path.clone();
        tokio::spawn(async move {
            let mut s = connect(&path).await;
            ask(&mut s, "hold.com", port).await
        })
    };
    let let_go = || {
        let (lock, released) = &*gate;
        *lock.lock().unwrap() = true;
        released.notify_all();
    };
    // The name no longer passes: 02, and nothing connected to.
    let asking = ask_hold();
    tokio::time::timeout(Duration::from_secs(5), entered.notified()).await.unwrap();
    proxy.set_policy(Policy { names: vec!["other.com".into()], ports: vec![port], any_name: false });
    let_go();
    assert_eq!(tokio::time::timeout(Duration::from_secs(5), asking).await.unwrap().unwrap(), 0x02);
    until(|| refused(&proxy.counters(), "policy_changed") == 1).await;
    assert_eq!(server.connections.load(Ordering::SeqCst), 0, "nothing was connected to");
    // A swap that still passes the name grants.
    proxy.set_policy(Policy { names: vec!["hold.com".into()], ports: vec![port], any_name: false });
    let asking = ask_hold();
    tokio::time::timeout(Duration::from_secs(5), entered.notified()).await.unwrap();
    proxy.set_policy(Policy { names: vec!["hold.com".into()], ports: vec![port], any_name: true });
    let_go();
    assert_eq!(tokio::time::timeout(Duration::from_secs(5), asking).await.unwrap().unwrap(), 0x00);
    proxy.shutdown().await;
    server.task.abort();
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

/// At most 64 connections at once, handshakes counted; past it a
/// connection is closed before its greeting is read.
#[tokio::test]
async fn the_cap() {
    let h = Harness::echo(vec![]).await;
    let mut held = Vec::new();
    for _ in 0..crate::CAP {
        held.push(granted(&h, "echo.com").await);
    }
    until(|| h.proxy.counters().granted == crate::CAP as u64).await;
    let mut extra = connect(&h.path).await;
    assert!(tokio::time::timeout(Duration::from_secs(5), closed(&mut extra)).await.unwrap(), "closed unread");
    until(|| refused(&h.proxy.counters(), "cap") == 1).await;
    let counters = h.proxy.counters();
    assert_eq!(counters.granted, crate::CAP as u64);
    assert_eq!(counters.tunnels_open, crate::CAP as u64);
    // One let go: its place is taken.
    drop(held.pop());
    let mut again = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let mut s = connect(&h.path).await;
            if ask(&mut s, "echo.com", h.server.port).await == 0 {
                break s;
            }
            assert!(closed(&mut s).await);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("a place");
    send_frame(&mut again, 0x00, b"back").await;
    assert_eq!(recv_frame(&mut again).await, Some((0x00, b"back".to_vec())));
    h.shutdown().await;
}

/// `shutdown`: stops listening, closes every tunnel (no `rst`: the guest is
/// being ended), ends every handshake, removes a socket `bind` made, and
/// returns once every task has.
#[tokio::test]
async fn shutdown_closes_every_tunnel_and_stops_listening() {
    let h = Harness::echo(vec![]).await;
    let mut a = granted(&h, "echo.com").await;
    let mut b = granted(&h, "echo.com").await;
    let mut mid_handshake = connect(&h.path).await;
    until(|| h.server.connections.load(Ordering::SeqCst) == 2).await;
    let Harness { proxy, server, path, .. } = h;
    assert_eq!(proxy.counters().granted, 2);
    tokio::time::timeout(Duration::from_secs(5), proxy.shutdown()).await.expect("shutdown returns");
    assert_eq!(recv_frame(&mut a).await, None, "closed, no frame");
    assert_eq!(recv_frame(&mut b).await, None, "closed, no frame");
    // The handshake in flight ends too: nothing, or its limit's reply.
    let mut left = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match mid_handshake.read(&mut byte).await {
            Ok(0) | Err(_) => break,
            Ok(_) => left.push(byte[0]),
        }
    }
    assert!(left.is_empty() || left == [5, 4, 0, 1, 0, 0, 0, 0, 0, 0], "{left:?}");
    assert!(!path.exists(), "the socket file is removed");
    assert!(UnixStream::connect(&path).await.is_err(), "nothing listens");
    until(|| server.seen_reset()).await;
    server.task.abort();
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

/// HS-111: a granted tunnel's record carries its name, port, outcome and bytes each way; one
/// still open is answered with its bytes so far, and the shutdown finalizes it with them and
/// `shutdown`, as it does a handshake in flight (nothing asked, `shutdown`). The log has no
/// name, as ever.
#[tokio::test]
async fn a_granted_tunnel_s_record_has_its_bytes_and_the_shutdown_finalizes_an_open_one() {
    let mut h = Harness::echo(vec![]).await;
    h.proxy.record_connections();
    let port = h.server.port;
    // A: a whole tunnel.
    let mut a = granted(&h, "echo.com").await;
    send_frame(&mut a, 0x00, b"over the bridge\n").await;
    assert_eq!(recv_frame(&mut a).await, Some((0x00, b"over the bridge\n".to_vec())));
    send_frame(&mut a, 0x01, b"").await;
    assert_eq!(recv_frame(&mut a).await, Some((0x01, Vec::new())));
    assert!(closed(&mut a).await);
    until(|| h.proxy.counters().egress_bytes == 16).await;
    // B: left open with bytes each way.
    let mut b = granted(&h, "echo.com").await;
    send_frame(&mut b, 0x00, b"hello").await;
    assert_eq!(recv_frame(&mut b).await, Some((0x00, b"hello".to_vec())));
    // C: a greeting and nothing more.
    let mut c = connect(&h.path).await;
    assert_eq!(greet(&mut c).await, [5, 0]);
    let page = h.proxy.connections();
    assert_eq!(page.connections.len(), 3, "{:?}", page.connections);
    assert_eq!(page.connections[0]["outcome"], "both_fin");
    assert_eq!(page.connections[0]["host"], "echo.com");
    assert_eq!(page.connections[0]["port"], port);
    assert_eq!(page.connections[0]["egress_bytes"], 16);
    assert_eq!(page.connections[0]["ingress_bytes"], 16);
    assert_eq!(page.connections[1]["outcome"], serde_json::Value::Null, "open");
    assert_eq!(page.connections[1]["egress_bytes"], 5);
    assert_eq!(page.connections[1]["ingress_bytes"], 5);
    assert_eq!(page.connections[2]["outcome"], serde_json::Value::Null);
    assert_eq!(page.connections[2]["host"], serde_json::Value::Null);
    assert!(page.total.is_none());
    assert!(!page.more);
    // The shutdown: every open attempt is finalized with what it had.
    tokio::time::timeout(Duration::from_secs(5), h.proxy.stop()).await.expect("stop returns");
    let page = h.proxy.connections();
    assert_eq!(page.connections.len(), 2, "the final versions of B and C: {:?}", page.connections);
    assert_eq!(page.connections[0]["seq"], 2);
    assert_eq!(page.connections[0]["outcome"], "shutdown");
    assert_eq!(page.connections[0]["egress_bytes"], 5);
    assert_eq!(page.connections[0]["ingress_bytes"], 5);
    assert_eq!(page.connections[1]["outcome"], "shutdown");
    assert_eq!(page.connections[1]["host"], serde_json::Value::Null);
    assert_eq!(page.connections[1]["port"], serde_json::Value::Null);
    assert_eq!(page.total.as_ref().unwrap()["count"], 0);
    assert!(!page.more);
    let Harness { proxy, server, path, .. } = h;
    drop(proxy);
    server.task.abort();
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

/// A listener made by someone else (the runner's fd 3): served, and the
/// socket file left alone at `shutdown`.
#[tokio::test]
async fn from_listener_serves_anothers_socket() {
    let dir = temp_dir("from-listener");
    let path = dir.join("given.sock");
    let listener = StdUnixListener::bind(&path).unwrap();
    let proxy = Proxy::from_listener(listener, policy(vec![]), Rules::default()).unwrap();
    let mut s = connect(&path).await;
    assert_eq!(ask(&mut s, "other.com", 443).await, 0x02);
    proxy.shutdown().await;
    assert!(path.exists(), "not this proxy's to remove");
    let _ = std::fs::remove_dir_all(dir);
}

/// What is logged: words and counts, never a name, an address or a byte
/// (G-9).
///
/// Run in a process of its own, where no other test logs (HS-98). `tracing` caches, for the
/// whole process, whether anyone wants a call site's lines, at the first line it logs. With at
/// most one subscriber it settles that without a lock, by asking the current default: a line
/// first logged by another test's thread before this one's subscriber is the default is cached
/// as wanted by nobody, and is missing here.
#[test]
fn the_log_has_words_and_counts_only() {
    const ALONE: &str = "HOSTSIDE_PROXY_LOG_TEST_ALONE";
    if std::env::var_os(ALONE).is_none() {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::the_log_has_words_and_counts_only"])
            .env(ALONE, "1")
            .output()
            .unwrap();
        let said = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        // `1 passed`: the name above still names this test.
        assert!(out.status.success() && said.contains("1 passed"), "{said}");
        return;
    }
    struct Capture(Arc<Mutex<Vec<u8>>>);
    impl Write for Capture {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let captured = Arc::new(Mutex::new(Vec::new()));
    let sink = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || Capture(sink.clone()))
        .without_time()
        .with_level(false)
        .with_target(false)
        .with_ansi(false)
        .compact()
        .finish();
    tracing::subscriber::set_global_default(subscriber).expect("the one subscriber of this test binary");
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    {
        runtime.block_on(async {
            let path = temp_dir("log").join("v.sock_1080");
            let server = Server::start(Behaviour::Echo).await;
            let (resolve, _) = resolver();
            let hooks = Hooks { resolve, judge: Arc::new(judge_allowing(&[])), limits: short_limits() };
            let proxy = Proxy::bind_for_test(&path, policy(vec![443, server.port]), Rules::default(), hooks).await.unwrap();
            let secret_name = "echo.com";
            let mut s = connect(&path).await;
            assert_eq!(ask(&mut s, secret_name, server.port).await, 0x00);
            let secret = b"SECRETPAYLOAD-of-the-guest";
            send_frame(&mut s, 0x00, secret).await;
            assert_eq!(recv_frame(&mut s).await, Some((0x00, secret.to_vec())));
            send_frame(&mut s, 0x01, b"").await;
            assert_eq!(recv_frame(&mut s).await, Some((0x01, vec![])));
            let mut r = connect(&path).await;
            assert_eq!(ask(&mut r, "private.com", 443).await, 0x02);
            proxy.set_policy(Policy { names: vec!["other.com".into()], ports: vec![], any_name: false });
            // Counted by name all the same, for the control channel alone.
            let names = proxy.counters().names;
            assert_eq!(names["echo.com"].granted, 1);
            assert_eq!(names["private.com"].refused.get("address_rule"), Some(&1));
            proxy.shutdown().await;
            server.task.abort();
            let _ = std::fs::remove_dir_all(path.parent().unwrap());
        })
    }
    let text = String::from_utf8(captured.lock().unwrap().clone()).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert!(!lines.is_empty(), "something was logged");
    for line in &lines {
        for token in line.split_whitespace() {
            // A word, or a word=count or word="word": nothing else.
            let token = token.replace('"', "");
            assert!(token.chars().all(|c| c.is_ascii_lowercase() || c == '_' || c == '=' || c.is_ascii_digit()), "{line:?}");
        }
    }
    assert!(!text.contains("echo.com") && !text.contains("private.com") && !text.contains("other.com"), "never a name:\n{text}");
    assert!(!text.contains("127.0.0.1"), "never an address:\n{text}");
    assert!(!text.contains("SECRET"), "never a byte:\n{text}");
    let n = "SECRETPAYLOAD-of-the-guest".len();
    assert!(text.contains("granted\n") && text.contains("refused word=\"address_rule\"\n") && text.contains(&format!("ended how=\"both_fin\" egress={n} ingress={n}\n")), "{text}");
    assert!(text.contains("policy generation=1 names=1 any_name=false closed=0\n") && text.contains("shutdown\n"), "{text}");
}

use std::os::unix::net::UnixListener as StdUnixListener;

/// Each hostname a request got as far as is counted on its own: its grants,
/// and its refusals by word (one the policy refuses, one the lookup or the
/// rule does, a timeout, a live tunnel a swap closes). A request with no
/// valid name (a literal, no dot, not SOCKS5) counts under none.
#[tokio::test]
async fn names_are_counted_by_what_became_of_them() {
    let holder = closed_port();
    let shut = holder.port();
    let h = Harness::echo(vec![443, shut]).await;
    let port = h.server.port;
    let mut tunnel = granted(&h, "echo.com").await;
    send_frame(&mut tunnel, 0x00, b"x").await;
    assert_eq!(recv_frame(&mut tunnel).await, Some((0x00, b"x".to_vec())));
    // Another grant of the same name as normalised, ended cleanly both ways.
    let mut done = granted(&h, "ECHO.com.").await;
    send_frame(&mut done, 0x01, b"").await;
    assert_eq!(recv_frame(&mut done).await, Some((0x01, vec![])));
    assert!(closed(&mut done).await);
    for (name, port, code) in [
        ("other.com", port, 0x02),
        ("other.com", port, 0x02),
        ("echo.com", 8443, 0x02),
        ("private.com", 443, 0x02),
        ("none.com", 443, 0x04),
        ("err.com", 443, 0x04),
        ("closed.com", shut, 0x05),
        ("slow.com", 443, 0x04),
        ("1.2.3.4", 443, 0x02),
        ("nodot", 443, 0x02),
    ] {
        let mut s = connect(&h.path).await;
        assert_eq!(ask(&mut s, name, port).await, code, "{name}");
    }
    // The live tunnel, closed by a swap that drops its name.
    h.proxy.set_policy(Policy { names: vec!["loop.com".into()], ports: vec![port], any_name: false });
    assert_eq!(recv_frame(&mut tunnel).await, Some((0x02, vec![])), "the rst");
    until(|| refused(&h.proxy.counters(), "policy_changed") == 1).await;
    let names = h.proxy.counters().names;
    let n = |granted: u64, refused: &[(&'static str, u64)]| NameCounters { granted, refused: refused.iter().copied().collect(), warned: Default::default() };
    assert_eq!(names["echo.com"], n(2, &[("port", 1), ("policy_changed", 1)]), "normalised: one name");
    assert_eq!(names["other.com"], n(0, &[("not_allowed", 2)]));
    assert_eq!(names["private.com"], n(0, &[("address_rule", 1)]));
    assert_eq!(names["none.com"], n(0, &[("no_answer", 1)]));
    assert_eq!(names["err.com"], n(0, &[("no_answer", 1)]));
    assert_eq!(names["closed.com"], n(0, &[("refused", 1)]));
    assert!(names["slow.com"] == n(0, &[("lookup_timeout", 1)]) || names["slow.com"] == n(0, &[("handshake_timeout", 1)]), "{:?}", names["slow.com"]);
    assert_eq!(names.len(), 7, "a literal and a name with no dot are none: {names:?}");
    let total: u64 = names.values().map(|c| c.granted).sum();
    assert_eq!(total, h.proxy.counters().granted, "every grant is a name's");
    h.shutdown().await;
}

/// At most `NAMES_MAX` names are counted on their own; every one past them
/// is counted under `(others)`, and a name already counted keeps its own.
/// A name that is granted is not one of those past them while a name that
/// was only refused holds a place: a guest that asks for junk first does not
/// thereby choose that its grants go unnamed.
#[tokio::test]
async fn the_names_are_bounded_and_a_granted_name_is_kept_before_a_refused_one() {
    let h = Harness::echo(vec![443]).await;
    let extra = 20;
    for i in 0..NAMES_MAX + extra {
        let mut s = connect(&h.path).await;
        assert_eq!(ask(&mut s, &format!("n{i}.example.net"), 443).await, 0x02);
    }
    let mut s = connect(&h.path).await;
    assert_eq!(ask(&mut s, &format!("n{}.example.net", NAMES_MAX - 1), 443).await, 0x02, "one already counted");
    let names = h.proxy.counters().names;
    assert_eq!(names.len(), NAMES_MAX + 1, "the names and (others)");
    assert_eq!(names[&format!("n{}.example.net", NAMES_MAX - 1)].refused.get("not_allowed"), Some(&2));
    assert!(!names.contains_key(&format!("n{NAMES_MAX}.example.net")));
    assert_eq!(names[OTHERS], NameCounters { granted: 0, refused: [("not_allowed", extra as u64)].into_iter().collect(), warned: Default::default() });

    // Every place is a refused name's. Two names are granted, one of them twice:
    // each has a place, and what the names that gave way were refused is (others)'s.
    for name in ["echo.com", "loop.com", "echo.com"] {
        let mut s = connect(&h.path).await;
        assert_eq!(ask(&mut s, name, h.server.port).await, 0x00, "{name}");
    }
    until(|| h.proxy.counters().granted == 3).await;
    let counters = h.proxy.counters();
    let names = &counters.names;
    assert_eq!(names.len(), NAMES_MAX + 1, "still the names and (others)");
    assert_eq!((names["echo.com"].granted, names["loop.com"].granted), (2, 1));
    assert_eq!(names[OTHERS].granted, 0, "no grant went unnamed");
    let junk = names.iter().filter(|(name, _)| name.ends_with(".example.net")).count();
    assert_eq!(junk, NAMES_MAX - 2, "two refused names gave way");
    let refused: u64 = names.values().map(|c| c.refused.get("not_allowed").copied().unwrap_or(0)).sum();
    assert_eq!(refused, (NAMES_MAX + extra + 1) as u64, "and no refusal was lost with them");
    assert_eq!(refused, counters.refused["not_allowed"]);
    // A refused name never takes a granted one's place, nor another refused one's.
    let mut s = connect(&h.path).await;
    assert_eq!(ask(&mut s, "late.example.net", 443).await, 0x02);
    let names = h.proxy.counters().names;
    assert!(!names.contains_key("late.example.net") && names.contains_key("echo.com") && names.contains_key("loop.com"));
    h.shutdown().await;
}

// ------------------------------------------------- the TLS name check (HS-71)

use crate::TlsNameCheck;
use crate::tls::hello;

/// An echo server behind a proxy whose first records are checked as `mode`
/// says, the policy as `policy`.
async fn checked(mode: TlsNameCheck, policy: Policy) -> Harness {
    let (resolve, asked) = resolver();
    let mut h = Harness::start_with(Behaviour::Echo, policy, resolve, &[], Rules { tls_name_check: mode, ..Rules::default() }).await;
    h.asked = asked;
    h
}

fn names_policy() -> Policy {
    policy(vec![])
}

/// What the guest reads back, up to `n` bytes, as the data frames' payloads.
async fn read_back(s: &mut UnixStream, n: usize) -> Vec<u8> {
    let mut back = Vec::new();
    while back.len() < n {
        let (ty, payload) = tokio::time::timeout(Duration::from_secs(5), recv_frame(s)).await.expect("in time").expect("a frame");
        assert_eq!(ty, 0x00);
        back.extend_from_slice(&payload);
    }
    back
}

/// The tunnel was refused by the name check: an `rst`, then the close; the
/// outside never saw a byte; the word is counted as a refusal, for the
/// name, and not as a warning.
async fn assert_refused(h: &Harness, s: &mut UnixStream, name: &str, word: &str) {
    assert_eq!(recv_frame(s).await, Some((0x02, vec![])), "an rst to the guest, for {word}");
    assert!(closed(s).await);
    until(|| refused(&h.proxy.counters(), word) == 1).await;
    let counters = h.proxy.counters();
    assert_eq!(counters.granted, 1, "a connection can be a grant and a refusal");
    assert_eq!(counters.refused.len(), 1, "{:?}", counters.refused);
    assert_eq!(counters.names[name].refused.get(word), Some(&1));
    assert!(counters.warned.is_empty() && counters.names[name].warned.is_empty());
    assert_eq!(h.server.received.load(Ordering::SeqCst), 0, "the outside got no byte");
}

#[tokio::test]
async fn enforce_passes_the_granted_name_and_what_follows_it() {
    let h = checked(TlsNameCheck::Enforce, names_policy()).await;
    let hello = hello::for_host("Echo.com");
    let mut s = granted(&h, "echo.com").await;
    send_frame(&mut s, 0x00, &hello).await;
    assert_eq!(read_back(&mut s, hello.len()).await, hello, "the record reached the outside unchanged");
    // Later bytes are not looked at.
    send_frame(&mut s, 0x00, b"not tls at all").await;
    assert_eq!(read_back(&mut s, 14).await, b"not tls at all");
    // A hello and what follows it in one frame: all of it passes.
    let mut s2 = granted(&h, "echo.com").await;
    let mut both = hello.clone();
    both.extend_from_slice(b"more");
    send_frame(&mut s2, 0x00, &both).await;
    assert_eq!(read_back(&mut s2, both.len()).await, both);
    let counters = h.proxy.counters();
    assert!(counters.refused.is_empty() && counters.warned.is_empty(), "{counters:?}");
    assert_eq!(counters.egress_bytes, (hello.len() + 14 + both.len()) as u64);
    h.shutdown().await;
}

#[tokio::test]
async fn enforce_holds_a_hello_split_over_frames_until_it_is_whole() {
    let h = checked(TlsNameCheck::Enforce, names_policy()).await;
    let hello = hello::for_host("echo.com");
    let mut s = granted(&h, "echo.com").await;
    let (a, rest) = hello.split_at(3);
    let (b, c) = rest.split_at(20);
    send_frame(&mut s, 0x00, a).await;
    send_frame(&mut s, 0x00, b"").await;
    send_frame(&mut s, 0x00, b).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(h.server.received.load(Ordering::SeqCst), 0, "held: the record is not whole");
    send_frame(&mut s, 0x00, c).await;
    assert_eq!(read_back(&mut s, hello.len()).await, hello);
    assert_eq!(h.server.received.load(Ordering::SeqCst), hello.len() as u64);
    assert!(h.proxy.counters().refused.is_empty());
    h.shutdown().await;
}

#[tokio::test]
async fn enforce_refuses_what_the_check_refuses_with_nothing_written_outside() {
    let ech = hello::record(&[hello::sni_extension("echo.com"), hello::extension(0xfe0d, &[0, 1, 2])]);
    let mut overlong = hello::for_host("echo.com");
    overlong[8] = 0xff;
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        ("another name", hello::for_host("other.com"), "tls_name"),
        ("a name the policy allows, but not this one", hello::for_host("loop.com"), "tls_name"),
        ("no name", hello::record(&[]), "tls_no_name"),
        ("ECH, with the outer name right", ech, "tls_ech"),
        ("another protocol", b"GET / HTTP/1.1\r\nHost: echo.com\r\n\r\n".to_vec(), "not_tls"),
        ("a hello longer than its record", overlong, "not_tls"),
        ("a record that cannot be one", vec![0x16, 3, 1, 0xff, 0xff, 0], "not_tls"),
    ];
    for (what, bytes, word) in cases {
        let h = checked(TlsNameCheck::Enforce, names_policy()).await;
        let mut s = granted(&h, "echo.com").await;
        send_frame(&mut s, 0x00, &bytes).await;
        assert_refused(&h, &mut s, "echo.com", word).await;
        eprintln!("ok: {what}");
        h.shutdown().await;
    }
}

#[tokio::test]
async fn enforce_wants_the_name_equal_under_a_wildcard_too() {
    let policy = Policy { names: vec!["*.example.org".into()], ports: vec![], any_name: false };
    let h = checked(TlsNameCheck::Enforce, policy.clone()).await;
    let mut s = granted(&h, "a.example.org").await;
    send_frame(&mut s, 0x00, &hello::for_host("b.example.org")).await;
    assert_refused(&h, &mut s, "a.example.org", "tls_name").await;
    h.shutdown().await;
    let h = checked(TlsNameCheck::Enforce, policy).await;
    let mut s = granted(&h, "a.example.org").await;
    let hello = hello::for_host("a.example.org");
    send_frame(&mut s, 0x00, &hello).await;
    assert_eq!(read_back(&mut s, hello.len()).await, hello);
    h.shutdown().await;
}

#[tokio::test]
async fn enforce_refuses_a_record_that_is_not_whole_in_time_or_before_a_fin() {
    let h = checked(TlsNameCheck::Enforce, names_policy()).await;
    let mut s = granted(&h, "echo.com").await;
    send_frame(&mut s, 0x00, &hello::for_host("echo.com")[..10]).await;
    assert_refused(&h, &mut s, "echo.com", "not_tls").await;
    h.shutdown().await;
    // Nothing at all within the limit.
    let h = checked(TlsNameCheck::Enforce, names_policy()).await;
    let mut s = granted(&h, "echo.com").await;
    assert_refused(&h, &mut s, "echo.com", "not_tls").await;
    h.shutdown().await;
    // A fin inside the record.
    let h = checked(TlsNameCheck::Enforce, names_policy()).await;
    let mut s = granted(&h, "echo.com").await;
    send_frame(&mut s, 0x00, &hello::for_host("echo.com")[..10]).await;
    send_frame(&mut s, 0x01, b"").await;
    assert_refused(&h, &mut s, "echo.com", "not_tls").await;
    h.shutdown().await;
    // A fin before any byte is a close, not a refusal.
    let h = checked(TlsNameCheck::Enforce, names_policy()).await;
    let mut s = granted(&h, "echo.com").await;
    send_frame(&mut s, 0x01, b"").await;
    assert_eq!(recv_frame(&mut s).await, Some((0x01, vec![])));
    assert!(closed(&mut s).await);
    assert!(h.proxy.counters().refused.is_empty());
    h.shutdown().await;
}

#[tokio::test]
async fn enforce_leaves_an_any_name_policy_unchecked() {
    let policy = Policy { names: vec![], ports: vec![], any_name: true };
    let h = checked(TlsNameCheck::Enforce, policy).await;
    let mut s = granted(&h, "anything.example.net").await;
    send_frame(&mut s, 0x00, b"plain bytes").await;
    assert_eq!(read_back(&mut s, 11).await, b"plain bytes");
    let counters = h.proxy.counters();
    assert!(counters.refused.is_empty() && counters.warned.is_empty());
    h.shutdown().await;
}

async fn any_name_swap_closes_old_tunnel(mode: TlsNameCheck) {
    let policy = Policy { names: vec![], ports: vec![], any_name: true };
    let h = checked(mode, policy).await;
    let mut old = granted(&h, "allowed.example.com").await;
    h.proxy.set_policy(Policy { names: vec!["allowed.example.com".into()], ports: vec![h.server.port], any_name: false });

    let hello = hello::for_host("other.example.com");
    let mut frame = Vec::new();
    frame.extend_from_slice(&(hello.len() as u32 + 1).to_be_bytes());
    frame.push(0x00);
    frame.extend_from_slice(&hello);
    // The policy close may already have reached the socket.
    let _ = old.write_all(&frame).await;
    let response = tokio::time::timeout(Duration::from_secs(5), recv_frame(&mut old)).await.expect("old tunnel responds");
    assert_eq!(response, Some((0x02, vec![])), "old tunnel is reset after the policy swap");
    assert!(closed(&mut old).await);
    until(|| refused(&h.proxy.counters(), "policy_changed") == 1).await;
    assert_eq!(h.server.received.load(Ordering::SeqCst), 0);

    let mut new = granted(&h, "allowed.example.com").await;
    send_frame(&mut new, 0x00, &hello).await;
    match mode {
        TlsNameCheck::Enforce => {
            assert_eq!(recv_frame(&mut new).await, Some((0x02, vec![])));
            assert!(closed(&mut new).await);
            until(|| refused(&h.proxy.counters(), "tls_name") == 1).await;
            assert_eq!(h.server.received.load(Ordering::SeqCst), 0);
        }
        TlsNameCheck::Log => {
            assert_eq!(read_back(&mut new, hello.len()).await, hello);
            until(|| h.proxy.counters().warned.get("tls_name") == Some(&1)).await;
        }
        TlsNameCheck::Off => unreachable!(),
    }
    h.shutdown().await;
}

#[tokio::test]
async fn any_name_swap_closes_old_tunnel_enforce() {
    any_name_swap_closes_old_tunnel(TlsNameCheck::Enforce).await;
}

#[tokio::test]
async fn any_name_swap_closes_old_tunnel_log() {
    any_name_swap_closes_old_tunnel(TlsNameCheck::Log).await;
}

#[tokio::test]
async fn handshake_uses_the_policy_at_registration_for_tls() {
    for mode in [TlsNameCheck::Enforce, TlsNameCheck::Log] {
        for initially_any in [true, false] {
            let entered = Arc::new(tokio::sync::Notify::new());
            let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
            let (entered_in, gate_in) = (entered.clone(), gate.clone());
            let resolve: Resolve = Arc::new(move |_| {
                entered_in.notify_one();
                let (lock, ready) = &*gate_in;
                let mut open = lock.lock().unwrap();
                while !*open {
                    open = ready.wait(open).unwrap();
                }
                Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
            });
            let policy = Policy { names: vec!["allowed.example.com".into()], ports: vec![], any_name: initially_any };
            let h = Harness::start_with(Behaviour::Echo, policy, resolve, &[], Rules { tls_name_check: mode, ..Rules::default() }).await;
            let path = h.path.clone();
            let port = h.server.port;
            let asking = tokio::spawn(async move {
                let mut s = connect(&path).await;
                assert_eq!(ask(&mut s, "allowed.example.com", port).await, 0);
                s
            });
            tokio::time::timeout(Duration::from_secs(5), entered.notified()).await.unwrap();
            h.proxy.set_policy(Policy { names: vec!["allowed.example.com".into()], ports: vec![port], any_name: !initially_any });
            let (lock, ready) = &*gate;
            *lock.lock().unwrap() = true;
            ready.notify_all();
            let mut s = tokio::time::timeout(Duration::from_secs(5), asking).await.unwrap().unwrap();
            let hello = hello::for_host("other.example.com");
            send_frame(&mut s, 0x00, &hello).await;
            if initially_any && mode == TlsNameCheck::Enforce {
                assert_eq!(recv_frame(&mut s).await, Some((0x02, vec![])));
                until(|| refused(&h.proxy.counters(), "tls_name") == 1).await;
            } else {
                assert_eq!(read_back(&mut s, hello.len()).await, hello);
                if initially_any {
                    until(|| h.proxy.counters().warned.get("tls_name") == Some(&1)).await;
                } else {
                    assert!(h.proxy.counters().warned.is_empty());
                }
            }
            h.shutdown().await;
        }
    }
}

#[tokio::test]
async fn log_passes_every_byte_at_once_and_counts_what_enforce_would_refuse() {
    let h = checked(TlsNameCheck::Log, names_policy()).await;
    // A hello for another name: through, unchanged, and counted.
    let hello = hello::for_host("other.com");
    let mut s = granted(&h, "echo.com").await;
    send_frame(&mut s, 0x00, &hello[..7]).await;
    // Not held: the first bytes are echoed before the record is whole.
    assert_eq!(read_back(&mut s, 7).await, hello[..7].to_vec());
    send_frame(&mut s, 0x00, &hello[7..]).await;
    assert_eq!(read_back(&mut s, hello.len() - 7).await, hello[7..].to_vec());
    until(|| h.proxy.counters().warned.get("tls_name") == Some(&1)).await;
    // Only the first record is looked at.
    send_frame(&mut s, 0x00, &hello::record(&[])).await;
    read_back(&mut s, hello::record(&[]).len()).await;
    // Another protocol, a hello that is right (nothing counted), and a record cut short by the close.
    let mut plain = granted(&h, "echo.com").await;
    send_frame(&mut plain, 0x00, b"hello there").await;
    assert_eq!(read_back(&mut plain, 11).await, b"hello there");
    let mut right = granted(&h, "echo.com").await;
    let good = hello::for_host("echo.com");
    send_frame(&mut right, 0x00, &good).await;
    assert_eq!(read_back(&mut right, good.len()).await, good);
    let mut cut = granted(&h, "echo.com").await;
    send_frame(&mut cut, 0x00, &good[..9]).await;
    assert_eq!(read_back(&mut cut, 9).await, good[..9].to_vec());
    send_frame(&mut cut, 0x01, b"").await;
    until(|| h.proxy.counters().warned.get("not_tls") == Some(&2)).await;
    let counters = h.proxy.counters();
    assert!(counters.refused.is_empty(), "log refuses nothing: {:?}", counters.refused);
    assert_eq!(counters.warned, [("not_tls", 2), ("tls_name", 1)].into_iter().collect());
    assert_eq!(counters.names["echo.com"].warned, counters.warned, "by name too");
    assert_eq!(counters.granted, 4);
    // Each is a closed word of the same list.
    for word in counters.warned.keys() {
        assert!(crate::REFUSAL_WORDS.contains(word));
    }
    // The answer carries `warned` only when there is one.
    let json = serde_json::to_value(&counters).unwrap();
    assert_eq!(json["warned"]["tls_name"], 1);
    assert_eq!(json["names"]["echo.com"]["warned"]["not_tls"], 2);
    h.shutdown().await;
}

#[tokio::test]
async fn off_checks_and_counts_nothing_and_a_clean_answer_has_no_warned() {
    let h = checked(TlsNameCheck::Off, names_policy()).await;
    let mut s = granted(&h, "echo.com").await;
    send_frame(&mut s, 0x00, &hello::for_host("other.com")).await;
    read_back(&mut s, hello::for_host("other.com").len()).await;
    send_frame(&mut s, 0x00, b"junk").await;
    read_back(&mut s, 4).await;
    let counters = h.proxy.counters();
    assert!(counters.refused.is_empty() && counters.warned.is_empty());
    let json = serde_json::to_string(&counters).unwrap();
    assert!(!json.contains("warned"), "{json}");
    h.shutdown().await;
}

/// The mode of the library's own default is `off`: what the test harness's
/// `Rules::default()` has meant all along.
#[test]
fn the_library_default_is_off() {
    assert_eq!(Rules::default().tls_name_check, TlsNameCheck::Off);
}

// ----------------------------------- real ClientHellos, and the first record's bounds

/// Whole first records of real clients, captured with a local listener that read the first TLS
/// record each client sent when it was asked to connect with the server name
/// `registry.npmjs.org`: `curl` (517 bytes), `openssl s_client` (320), Python's `ssl` (517) and
/// Node 24 (1595, with an X25519MLKEM768 key share). `openssl-nosni` is `openssl s_client` with
/// no server name (293). They hold random bytes and no secret.
const REAL: [(&str, &[u8]); 4] = [
    ("curl", include_bytes!("../testdata/hellos/curl.bin")),
    ("openssl", include_bytes!("../testdata/hellos/openssl.bin")),
    ("python", include_bytes!("../testdata/hellos/python.bin")),
    ("node", include_bytes!("../testdata/hellos/node.bin")),
];
const REAL_NO_SNI: &[u8] = include_bytes!("../testdata/hellos/openssl-nosni.bin");
const REAL_NAME: &str = "registry.npmjs.org";

fn real_policy() -> Policy {
    Policy { names: vec![REAL_NAME.into(), "other.example.org".into()], ports: vec![], any_name: false }
}

#[tokio::test]
async fn real_client_hellos_pass_enforce_for_their_name() {
    for (client, hello) in REAL {
        let h = checked(TlsNameCheck::Enforce, real_policy()).await;
        let mut s = granted(&h, REAL_NAME).await;
        send_frame(&mut s, 0x00, hello).await;
        assert_eq!(read_back(&mut s, hello.len()).await, hello, "{client}");
        assert!(h.proxy.counters().refused.is_empty(), "{client}");
        h.shutdown().await;
    }
}

#[tokio::test]
async fn real_client_hellos_are_refused_for_another_name_or_none() {
    for (client, hello) in REAL {
        let h = checked(TlsNameCheck::Enforce, real_policy()).await;
        let mut s = granted(&h, "other.example.org").await;
        send_frame(&mut s, 0x00, hello).await;
        eprintln!("{client}");
        assert_refused(&h, &mut s, "other.example.org", "tls_name").await;
        h.shutdown().await;
    }
    let h = checked(TlsNameCheck::Enforce, real_policy()).await;
    let mut s = granted(&h, REAL_NAME).await;
    send_frame(&mut s, 0x00, REAL_NO_SNI).await;
    assert_refused(&h, &mut s, REAL_NAME, "tls_no_name").await;
    h.shutdown().await;
}

#[tokio::test]
async fn a_real_hello_split_anywhere_across_frames_still_passes() {
    let node = REAL[3].1;
    for cuts in [vec![1], vec![4], vec![5], vec![6], vec![100], vec![800], vec![node.len() - 1], vec![3, 9, 700, 1500]] {
        let h = checked(TlsNameCheck::Enforce, real_policy()).await;
        let mut s = granted(&h, REAL_NAME).await;
        let mut at = 0;
        for cut in cuts.iter().copied().chain([node.len()]) {
            send_frame(&mut s, 0x00, &node[at..cut]).await;
            at = cut;
            if at < node.len() {
                tokio::time::sleep(Duration::from_millis(20)).await;
                assert_eq!(h.server.received.load(Ordering::SeqCst), 0, "{cuts:?}: held until whole");
            }
        }
        assert_eq!(read_back(&mut s, node.len()).await, node, "{cuts:?}");
        h.shutdown().await;
    }
}

/// A valid ClientHello record of the largest size a record can be, 5 + 2^14 bytes.
fn largest_hello(host: &str) -> Vec<u8> {
    let probe = hello::record(&[hello::sni_extension(host), hello::extension(21, &[])]);
    let pad = 5 + (1 << 14) - probe.len();
    let record = hello::record(&[hello::sni_extension(host), hello::extension(21, &vec![0u8; pad])]);
    assert_eq!(record.len(), 5 + (1 << 14));
    record
}

/// What follows the first record in the frame that completes it is not held with it, and goes
/// after it, intact and in order, once the record passes. (That at most the record's own
/// 5 + 2^14 bytes are ever held is `tls::wanted`'s, tried in its own test.)
#[tokio::test]
async fn bytes_after_the_first_record_in_its_frame_follow_it_intact() {
    let h = checked(TlsNameCheck::Enforce, names_policy()).await;
    let mut frame = largest_hello("echo.com");
    let tail: Vec<u8> = (0..(64 << 10) - frame.len()).map(|i| (i % 253) as u8).collect();
    frame.extend_from_slice(&tail);
    assert_eq!(frame.len(), 64 << 10);
    let mut s = granted(&h, "echo.com").await;
    send_frame(&mut s, 0x00, &frame).await;
    assert_eq!(read_back(&mut s, frame.len()).await, frame);
    assert_eq!(h.server.received.load(Ordering::SeqCst), frame.len() as u64);
    assert!(h.proxy.counters().refused.is_empty());
    h.shutdown().await;
    // A failing record with a full frame behind it: refused, and none of the frame written.
    let h = checked(TlsNameCheck::Enforce, names_policy()).await;
    let mut frame = largest_hello("other.com");
    frame.resize(64 << 10, 7);
    let mut s = granted(&h, "echo.com").await;
    send_frame(&mut s, 0x00, &frame).await;
    assert_refused(&h, &mut s, "echo.com", "tls_name").await;
    h.shutdown().await;
}

/// The guest's connection ending inside a frame, or between frames, with part of the first
/// record held, is `not_tls`, counted; a close with nothing held is a close.
#[tokio::test]
async fn enforce_counts_a_guest_that_vanishes_with_a_part_of_the_record_held() {
    let hello = hello::for_host("echo.com");
    let (a, b) = (hello.len() / 2, hello.len());
    // Between frames.
    let h = checked(TlsNameCheck::Enforce, names_policy()).await;
    let mut s = granted(&h, "echo.com").await;
    send_frame(&mut s, 0x00, &hello[..a]).await;
    drop(s);
    until(|| refused(&h.proxy.counters(), "not_tls") == 1).await;
    assert_eq!(h.server.received.load(Ordering::SeqCst), 0);
    assert_eq!(h.proxy.counters().names["echo.com"].refused.get("not_tls"), Some(&1));
    h.shutdown().await;
    // Inside a frame: its header and part of its payload.
    let h = checked(TlsNameCheck::Enforce, names_policy()).await;
    let mut s = granted(&h, "echo.com").await;
    send_frame(&mut s, 0x00, &hello[..a]).await;
    let mut cut = ((b - a) as u32 + 1).to_be_bytes().to_vec();
    cut.push(0x00);
    cut.extend_from_slice(&hello[a..a + 3]);
    s.write_all(&cut).await.unwrap();
    drop(s);
    until(|| refused(&h.proxy.counters(), "not_tls") == 1).await;
    assert_eq!(h.server.received.load(Ordering::SeqCst), 0);
    h.shutdown().await;
    // A first frame whose header promises 100 bytes, of which 10 come: not_tls, none outside.
    let h = checked(TlsNameCheck::Enforce, names_policy()).await;
    let mut s = granted(&h, "echo.com").await;
    let mut cut = 101u32.to_be_bytes().to_vec();
    cut.push(0x00);
    cut.extend_from_slice(&hello[..10]);
    s.write_all(&cut).await.unwrap();
    drop(s);
    until(|| refused(&h.proxy.counters(), "not_tls") == 1).await;
    assert_eq!(h.server.received.load(Ordering::SeqCst), 0);
    h.shutdown().await;
    // Under log the same is counted as a warning, and nothing was written.
    let h = checked(TlsNameCheck::Log, names_policy()).await;
    let mut s = granted(&h, "echo.com").await;
    s.write_all(&cut).await.unwrap();
    drop(s);
    until(|| h.proxy.counters().warned.get("not_tls") == Some(&1)).await;
    assert_eq!(h.server.received.load(Ordering::SeqCst), 0);
    assert!(h.proxy.counters().refused.is_empty());
    h.shutdown().await;
    // Inside the first frame's header, with nothing held: a close.
    let h = checked(TlsNameCheck::Enforce, names_policy()).await;
    let mut s = granted(&h, "echo.com").await;
    s.write_all(&[0, 0]).await.unwrap();
    drop(s);
    // And at a boundary with nothing held.
    let s = granted(&h, "echo.com").await;
    drop(s);
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(h.proxy.counters().refused.is_empty(), "{:?}", h.proxy.counters().refused);
    h.shutdown().await;
}
