//! hostside-gateway-relay: a loopback TCP port in front of the guest's capability socket.
//!
//! A program that wants an HTTP base URL on TCP (a coding-agent CLI's
//! `ANTHROPIC_BASE_URL`, say) cannot dial `$HOSTSIDE_CAP_SOCK`, the Unix socket the
//! capability gateway is reached by. This listens on `127.0.0.1:<port>` and
//! relays each accepted connection, byte for byte and in both directions, to
//! that socket. It reads no HTTP, adds nothing, removes nothing and keeps nothing:
//! `http://127.0.0.1:<port>/call/<capability>/<path>` is exactly
//! `curl --unix-socket "$HOSTSIDE_CAP_SOCK" http://localhost/call/<capability>/<path>`.
//! Whatever a call may do is the gateway's menu and the sandbox's grants
//! (docs/cap.md); this holds no credential and decides nothing.
//!
//!     hostside-gateway-relay --port 8787 [--sock PATH] [--max-conns N] [--idle-secs N]
//!
//! * **Loopback only.** The address is `127.0.0.1` and there is no option to
//!   change it: nothing outside the guest can reach it, and the guest has no
//!   network to be reached from. Any process in the guest can (as any can open
//!   the socket itself, and has the grants that are the guest's).
//! * **Streaming.** What is read from one side is written to the other at once:
//!   nothing is held back to fill a buffer, so an event stream arrives as the
//!   upstream sends it.
//! * **Limits.** At most `--max-conns` connections at once (default 32, at most
//!   64, the socket's own limit): one over is closed unanswered. A connection
//!   that has moved no byte either way for `--idle-secs` (default 330) is closed.
//!   This bounds silence: a call that keeps moving bytes is not cut by it; the gateway's
//!   per-capability `max_secs` decides the call's length.
//! * **One call a connection.** The gateway answers a guest's connection once
//!   and closes it. When it does, the answer has been written whole to the
//!   client, which is then sent its end (a FIN, not a reset), so a client that
//!   keeps connections alive finds this one ended and dials again. A client
//!   that is still sending (a body refused at its head) has the rest read and
//!   dropped, for at most 32 MiB, 30 s in all and 5 s between two reads, so
//!   that it can finish and read the whole answer; then the connection is
//!   closed. A client that half-closes after its request still gets its answer.
//! * **Clean stop.** `SIGTERM` or `SIGINT`: no new connection is taken, both
//!   sides of every open one are shut at once (whatever is still arriving), the
//!   process waits at most one second for its workers and exits `0`.
//! * It prints a line to stdout when it listens, and lines to stderr for a
//!   connection that could not be made or that a limit ended. Never a byte of
//!   what is relayed.
//!
//! Run it as any command that outlives the call that started it, for example
//! `setsid hostside-gateway-relay --port 8787 >/work/relay.log 2>&1 </dev/null &`, or as a
//! detached command of the broker's API.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Where the guest's agent puts the capability socket (`HOSTSIDE_CAP_SOCK` names it).
const DEFAULT_SOCK: &str = "/run/hostside/cap.sock";
/// The agent's own limit on connections to that socket (`crates/agent/src/cap.rs`).
const MAX_CONNS_LIMIT: usize = 64;
const DEFAULT_MAX_CONNS: usize = 32;
/// Bounds silence on a connection; the gateway's per-capability max_secs decides call length.
const DEFAULT_IDLE_SECS: u64 = 330;
const MAX_IDLE_SECS: u64 = 3600;
/// How often a waiting read looks at the stop flag and the idle clock.
const POLL: Duration = Duration::from_millis(250);
/// What a stop waits for the workers to be gone, after every open connection has been shut: the
/// process then exits whatever is left.
const STOP_WAIT: Duration = Duration::from_secs(1);
/// After the gateway's answer, what a client still sending is read and dropped for: at most this
/// many bytes (the front takes a body of 16 MiB at most), this long in all, and with no more than
/// this long between two reads.
const DRAIN_MAX: u64 = 32 << 20;
const DRAIN_TOTAL: Duration = Duration::from_secs(30);
const DRAIN_QUIET: Duration = Duration::from_secs(5);

#[derive(Clone, Debug)]
struct Config {
    sock: PathBuf,
    max_conns: usize,
    idle: Duration,
}

struct Args {
    port: u16,
    config: Config,
}

const USAGE: &str = "usage: hostside-gateway-relay --port PORT [--sock PATH] [--max-conns N] [--idle-secs N]\n\
  listens on 127.0.0.1:PORT (loopback only; 0 picks a port and says which) and relays each\n\
  connection byte for byte to the capability socket: --sock, else $HOSTSIDE_CAP_SOCK, else /run/hostside/cap.sock\n\
  --max-conns N   connections at once, 1 to 64 (default 32)\n\
  --idle-secs N   close a connection that moved no byte for N seconds, 1 to 3600 (default 330)";

fn parse_args(args: &[String], env_sock: Option<String>) -> Result<Args, String> {
    let mut port: Option<u16> = None;
    let mut sock: Option<PathBuf> = None;
    let mut max_conns = DEFAULT_MAX_CONNS;
    let mut idle_secs = DEFAULT_IDLE_SECS;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = |name: &str| it.next().cloned().ok_or_else(|| format!("{name} needs a value"));
        match a.as_str() {
            "--port" => port = Some(value("--port")?.parse().map_err(|_| "--port is not a port number (0 to 65535)".to_string())?),
            "--sock" => sock = Some(PathBuf::from(value("--sock")?)),
            "--max-conns" => {
                max_conns = value("--max-conns")?.parse().map_err(|_| "--max-conns is not a number".to_string())?;
                if !(1..=MAX_CONNS_LIMIT).contains(&max_conns) {
                    return Err(format!("--max-conns is 1 to {MAX_CONNS_LIMIT}"));
                }
            }
            "--idle-secs" => {
                idle_secs = value("--idle-secs")?.parse().map_err(|_| "--idle-secs is not a number".to_string())?;
                if !(1..=MAX_IDLE_SECS).contains(&idle_secs) {
                    return Err(format!("--idle-secs is 1 to {MAX_IDLE_SECS}"));
                }
            }
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    let port = port.ok_or("--port is required")?;
    let sock = sock
        .or_else(|| env_sock.filter(|s| !s.is_empty()).map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SOCK));
    Ok(Args { port, config: Config { sock, max_conns, idle: Duration::from_secs(idle_secs) } })
}

/// The one address this listens on, and the only one: no argument names another.
fn bind_loopback(port: u16) -> io::Result<TcpListener> {
    TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)))
}

static STOP_SIGNAL: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    STOP_SIGNAL.store(true, Ordering::SeqCst);
}

fn install_signals() {
    unsafe {
        let handler = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
        libc::signal(libc::SIGTERM, handler);
        libc::signal(libc::SIGINT, handler);
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.iter().any(|a| a == "--help" || a == "-h") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let args = match parse_args(&argv, // compat(HS-36): `SB_CAP_SOCK` is the old name, read second and silently.
        std::env::var("HOSTSIDE_CAP_SOCK").ok().filter(|s| !s.is_empty()).or_else(|| std::env::var("SB_CAP_SOCK").ok())) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("hostside-gateway-relay: {e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let listener = match bind_loopback(args.port) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("hostside-gateway-relay: cannot listen on 127.0.0.1:{}: {e}", args.port);
            return ExitCode::from(1);
        }
    };
    let bound = listener.local_addr().map(|a| a.port()).unwrap_or(args.port);
    install_signals();
    println!("hostside-gateway-relay: listening on 127.0.0.1:{bound}, relaying to {}", args.config.sock.display());
    let _ = io::stdout().flush();
    let stop = Arc::new(AtomicBool::new(false));
    serve(listener, args.config, stop, Some(&STOP_SIGNAL));
    eprintln!("hostside-gateway-relay: stopped");
    ExitCode::SUCCESS
}

/// The connections open now, by number: a clone of each side, so that a stop can close them at once.
type Live = Arc<Mutex<HashMap<u64, (TcpStream, UnixStream)>>>;

/// Accepts until `stop` (or the process's signal flag) is set, then closes every open connection
/// and waits at most `STOP_WAIT` for the workers to be gone.
fn serve(listener: TcpListener, config: Config, stop: Arc<AtomicBool>, signal: Option<&'static AtomicBool>) {
    if listener.set_nonblocking(true).is_err() {
        eprintln!("hostside-gateway-relay: cannot poll the listener");
        return;
    }
    let live = Arc::new(AtomicUsize::new(0));
    let registry: Live = Arc::new(Mutex::new(HashMap::new()));
    let mut count = 0u64;
    loop {
        if stop.load(Ordering::SeqCst) || signal.is_some_and(|s| s.load(Ordering::SeqCst)) {
            break;
        }
        match listener.accept() {
            Ok((client, _)) => {
                count += 1;
                if live.fetch_add(1, Ordering::SeqCst) >= config.max_conns {
                    live.fetch_sub(1, Ordering::SeqCst);
                    eprintln!("hostside-gateway-relay: connection {count} closed at the limit of {}", config.max_conns);
                    continue;
                }
                let (held, stop, config, registry) = (Arc::clone(&live), Arc::clone(&stop), config.clone(), Arc::clone(&registry));
                let n = count;
                let spawned = std::thread::Builder::new().spawn(move || {
                    handle(client, n, &config, &stop, signal, &registry);
                    held.fetch_sub(1, Ordering::SeqCst);
                });
                if spawned.is_err() {
                    live.fetch_sub(1, Ordering::SeqCst);
                }
            }
            Err(_) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
    stop.store(true, Ordering::SeqCst);
    // Both sides of every connection are shut, so each worker's read returns at once, whatever
    // is still arriving: no worker waits for its next timeout to see the stop.
    for (c, u) in registry.lock().unwrap().values() {
        let _ = c.shutdown(Shutdown::Both);
        let _ = u.shutdown(Shutdown::Both);
    }
    let until = Instant::now() + STOP_WAIT;
    while live.load(Ordering::SeqCst) > 0 && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn handle(client: TcpStream, n: u64, config: &Config, stop: &Arc<AtomicBool>, signal: Option<&'static AtomicBool>, registry: &Live) {
    let up = match UnixStream::connect(&config.sock) {
        Ok(u) => u,
        Err(e) => {
            eprintln!("hostside-gateway-relay: connection {n}: cannot reach {}: {}", config.sock.display(), e.kind());
            return;
        }
    };
    let _ = client.set_nonblocking(false);
    // A connection whose sockets cannot be cloned is not in the registry: on a stop it ends by its
    // own timeouts (the stop flag, seen at the next poll) and not at once.
    if let (Ok(c), Ok(u)) = (client.try_clone(), up.try_clone()) {
        registry.lock().unwrap().insert(n, (c, u));
    }
    let ctl = Arc::new(Ctl {
        start: Instant::now(),
        last: AtomicU64::new(0),
        done_at: AtomicU64::new(0),
        stopping: AtomicBool::new(false),
        stop: Arc::clone(stop),
        signal,
        idle: config.idle,
    });
    // A stop that came between the accept and the registration is seen here.
    if !ctl.stopped() {
        if let End::Idle = relay(client, up, &ctl) {
            eprintln!("hostside-gateway-relay: connection {n} closed after {} s without a byte", config.idle.as_secs());
        }
    }
    registry.lock().unwrap().remove(&n);
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum End {
    /// The side read from sent its end.
    Eof,
    /// A read failed, or the side written to is gone.
    Failed,
    /// The side written to is gone but this one is not: the gateway answered early and closed,
    /// while the client is still sending (a body over its limit).
    WriteFailed,
    /// No byte either way for the idle time.
    Idle,
    /// The relay is stopping.
    Stopped,
    /// After the gateway's answer: the client sent more than `DRAIN_MAX` bytes, was quiet for
    /// `DRAIN_QUIET`, or took more than `DRAIN_TOTAL`.
    Drained,
}

/// What one connection's two threads share.
struct Ctl {
    start: Instant,
    /// Milliseconds after `start` of the last byte moved, either way.
    last: AtomicU64,
    /// Milliseconds after `start`, plus one, when the gateway's side ended; 0 before.
    done_at: AtomicU64,
    /// This connection is being closed.
    stopping: AtomicBool,
    stop: Arc<AtomicBool>,
    signal: Option<&'static AtomicBool>,
    idle: Duration,
}

impl Ctl {
    fn now(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }
    fn stopped(&self) -> bool {
        self.stop.load(Ordering::SeqCst) || self.signal.is_some_and(|s| s.load(Ordering::SeqCst))
    }
}

fn shut(client: &TcpStream, up: &UnixStream) {
    let _ = client.shutdown(Shutdown::Both);
    let _ = up.shutdown(Shutdown::Both);
}

/// Moves bytes between the two. The gateway answers a connection once. When its side ends the
/// answer has been written whole, so the client is sent its end (a FIN, not a reset) and what it
/// is still sending is read and dropped, for at most `DRAIN_MAX` bytes, `DRAIN_TOTAL` and with no
/// more than `DRAIN_QUIET` between two reads: a client that is still uploading a refused body
/// then reads the whole answer; one that is not, and keeps its connection, is closed. The
/// client's own end ends the connection at once. When the client's side ends first, the gateway
/// hears it and its answer is still carried.
fn relay(client: TcpStream, up: UnixStream, ctl: &Arc<Ctl>) -> End {
    let _ = client.set_nodelay(true);
    for r in [client.set_read_timeout(Some(POLL)), up.set_read_timeout(Some(POLL)), client.set_write_timeout(Some(ctl.idle)), up.set_write_timeout(Some(ctl.idle))] {
        if r.is_err() {
            return End::Failed;
        }
    }
    let (Ok(client_r), Ok(up_w), Ok(client_all), Ok(up_all)) = (client.try_clone(), up.try_clone(), client.try_clone(), up.try_clone()) else { return End::Failed };

    // client -> gateway
    let uplink = {
        let ctl = Arc::clone(ctl);
        std::thread::Builder::new().spawn(move || {
            let (mut src, mut dst) = (client_r, up_w);
            let end = copy(&mut src, &mut dst, &ctl, u64::MAX);
            match end {
                // The client is done sending: the gateway hears it, and the answer still comes.
                End::Eof => {
                    let _ = dst.shutdown(Shutdown::Write);
                }
                // The gateway is not reading (it answered at the request's head and closed): the
                // rest of the upload is read and dropped, within the drain's bounds, so that the
                // client can finish sending and read the answer.
                End::WriteFailed => {
                    let end = copy(&mut src, &mut io::sink(), &ctl, DRAIN_MAX);
                    if end != End::Eof {
                        ctl.stopping.store(true, Ordering::SeqCst);
                        shut(&client_all, &up_all);
                    }
                }
                _ => {
                    ctl.stopping.store(true, Ordering::SeqCst);
                    shut(&client_all, &up_all);
                }
            }
            end
        })
    };
    let Ok(uplink) = uplink else { return End::Failed };

    // gateway -> client, on this thread
    let (mut src, mut dst) = (up, client);
    let end = copy(&mut src, &mut dst, ctl, u64::MAX);
    if end == End::Eof {
        ctl.done_at.store(ctl.now() + 1, Ordering::SeqCst);
        let _ = dst.shutdown(Shutdown::Write);
        let _ = src.shutdown(Shutdown::Both);
    } else {
        ctl.stopping.store(true, Ordering::SeqCst);
        shut(&dst, &src);
    }
    let up_end = uplink.join().unwrap_or(End::Failed);
    shut(&dst, &src);
    if up_end == End::Idle || end == End::Idle {
        End::Idle
    } else {
        end
    }
}

/// Copies `src` to `dst` as it arrives, until its end, an error, the idle time, a stop, or (more
/// than `limit` bytes, or after the gateway's end) the drain's bounds. A read returns what is
/// there, and it is written before the next read: nothing waits to fill a buffer.
fn copy<R: Read, W: Write>(src: &mut R, dst: &mut W, ctl: &Ctl, limit: u64) -> End {
    let mut buf = vec![0u8; 16 * 1024];
    let mut moved = 0u64;
    loop {
        match src.read(&mut buf) {
            Ok(0) => return End::Eof,
            Ok(n) => {
                ctl.last.store(ctl.now(), Ordering::Relaxed);
                if dst.write_all(&buf[..n]).is_err() {
                    return End::WriteFailed;
                }
                ctl.last.store(ctl.now(), Ordering::Relaxed);
                moved += n as u64;
                if moved > limit {
                    return End::Drained;
                }
            }
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => {
                if ctl.stopped() {
                    return End::Stopped;
                }
                if ctl.stopping.load(Ordering::SeqCst) {
                    return End::Failed;
                }
                let now = ctl.now();
                let quiet = now - ctl.last.load(Ordering::Relaxed);
                if quiet >= ctl.idle.as_millis() as u64 {
                    return End::Idle;
                }
                let done = ctl.done_at.load(Ordering::SeqCst);
                if done != 0 && (quiet >= DRAIN_QUIET.as_millis() as u64 || now.saturating_sub(done - 1) >= DRAIN_TOTAL.as_millis() as u64) {
                    return End::Drained;
                }
            }
            // A Unix socket closed with bytes unread (the gateway answered a body it did not read)
            // tells its peer so: after the data it had sent, that is its end.
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => return End::Eof,
            Err(_) => return End::Failed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::path::Path;
    use std::sync::atomic::AtomicUsize;

    fn temp_sock(name: &str) -> PathBuf {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!("hostside-gateway-relay-{name}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("cap.sock")
    }

    fn start(sock: &Path, max_conns: usize, idle: Duration) -> (u16, Arc<AtomicBool>, std::thread::JoinHandle<()>) {
        let listener = bind_loopback(0).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let config = Config { sock: sock.to_path_buf(), max_conns, idle };
        let s = Arc::clone(&stop);
        let t = std::thread::spawn(move || serve(listener, config, s, None));
        (port, stop, t)
    }

    fn dial(port: u16) -> TcpStream {
        let c = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        c
    }

    #[test]
    fn binds_loopback_only() {
        let l = bind_loopback(0).unwrap();
        assert_eq!(l.local_addr().unwrap().ip(), Ipv4Addr::LOCALHOST);
    }

    #[test]
    fn arguments() {
        let a = |v: &[&str], env: Option<&str>| parse_args(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>(), env.map(String::from));
        let ok = a(&["--port", "8787"], None).unwrap();
        assert_eq!((ok.port, ok.config.sock.as_path(), ok.config.max_conns, ok.config.idle), (8787, Path::new(DEFAULT_SOCK), 32, Duration::from_secs(330)));
        assert_eq!(a(&["--port", "1"], Some("/x/y.sock")).unwrap().config.sock, Path::new("/x/y.sock"));
        assert_eq!(a(&["--port", "1", "--sock", "/z"], Some("/x/y.sock")).unwrap().config.sock, Path::new("/z"));
        for bad in [&["--port"][..], &["--port", "70000"], &[], &["--port", "1", "--max-conns", "0"], &["--port", "1", "--max-conns", "65"], &["--port", "1", "--idle-secs", "0"], &["--port", "1", "--bind", "0.0.0.0"], &["8787"]] {
            assert!(a(bad, None).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn relays_both_ways_and_streams_without_holding_back() {
        let sock = temp_sock("stream");
        let gateway = UnixListener::bind(&sock).unwrap();
        let (port, stop, t) = start(&sock, 4, Duration::from_secs(30));
        let (got_tx, got_rx) = std::sync::mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let (mut s, _) = gateway.accept().unwrap();
            let mut got = [0u8; 5];
            s.read_exact(&mut got).unwrap();
            assert_eq!(&got, b"hello");
            // Each piece is sent only once the client has said it has the one before: a relay that
            // held a piece back to fill a buffer would wait here until the test timed out.
            for piece in [&b"one;"[..], b"two;", b"three;"] {
                s.write_all(piece).unwrap();
                got_rx.recv_timeout(Duration::from_secs(10)).expect("the client did not get the piece sent");
            }
            // Then its end: the connection is closed even though the client kept its side open.
        });
        let mut c = dial(port);
        c.write_all(b"hello").unwrap();
        let mut got = Vec::new();
        for want in [&b"one;"[..], b"two;", b"three;"] {
            let mut piece = vec![0u8; want.len()];
            c.read_exact(&mut piece).unwrap();
            assert_eq!(piece, want);
            got.extend_from_slice(&piece);
            got_tx.send(()).unwrap();
        }
        let mut rest = Vec::new();
        c.read_to_end(&mut rest).unwrap();
        assert!(rest.is_empty());
        assert_eq!(got, b"one;two;three;");
        server.join().unwrap();
        stop.store(true, Ordering::SeqCst);
        t.join().unwrap();
    }

    #[test]
    fn a_client_that_half_closes_still_gets_its_answer() {
        let sock = temp_sock("half");
        let gateway = UnixListener::bind(&sock).unwrap();
        let (port, stop, t) = start(&sock, 4, Duration::from_secs(30));
        let server = std::thread::spawn(move || {
            let (mut s, _) = gateway.accept().unwrap();
            let mut req = Vec::new();
            s.read_to_end(&mut req).unwrap(); // ends when the client's write side does
            s.write_all(b"answer to ").unwrap();
            s.write_all(&req).unwrap();
        });
        let mut c = dial(port);
        c.write_all(b"the request").unwrap();
        c.shutdown(Shutdown::Write).unwrap();
        let mut got = Vec::new();
        c.read_to_end(&mut got).unwrap();
        assert_eq!(got, b"answer to the request");
        server.join().unwrap();
        stop.store(true, Ordering::SeqCst);
        t.join().unwrap();
    }

    #[test]
    fn an_early_answer_to_a_body_still_being_sent_reaches_the_client() {
        let sock = temp_sock("early");
        let gateway = UnixListener::bind(&sock).unwrap();
        let (port, stop, t) = start(&sock, 4, Duration::from_secs(30));
        let server = std::thread::spawn(move || {
            let (mut s, _) = gateway.accept().unwrap();
            let mut head = [0u8; 16];
            s.read_exact(&mut head).unwrap();
            // Refused for its size at its head: answered, and closed with the body unread.
            s.write_all(b"HTTP/1.1 413 Too Large\r\n\r\n").unwrap();
        });
        let mut c = dial(port);
        // A client that sends its whole body (4 MiB) before it reads: every write must succeed, and
        // the answer must come whole, with no reset.
        let chunk = vec![7u8; 64 * 1024];
        for _ in 0..64 {
            c.write_all(&chunk).expect("the upload was cut");
        }
        let mut got = Vec::new();
        c.read_to_end(&mut got).expect("the answer was reset");
        assert_eq!(got, b"HTTP/1.1 413 Too Large\r\n\r\n");
        server.join().unwrap();
        stop.store(true, Ordering::SeqCst);
        t.join().unwrap();
    }

    #[test]
    fn a_large_body_goes_through_intact() {
        let sock = temp_sock("large");
        let gateway = UnixListener::bind(&sock).unwrap();
        let (port, stop, t) = start(&sock, 4, Duration::from_secs(30));
        let data: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
        let want = data.clone();
        let server = std::thread::spawn(move || {
            let (mut s, _) = gateway.accept().unwrap();
            let mut got = vec![0u8; want.len()];
            s.read_exact(&mut got).unwrap();
            assert!(got == want);
            s.write_all(&got).unwrap();
        });
        let mut c = dial(port);
        let mut w = c.try_clone().unwrap();
        let sender = std::thread::spawn(move || w.write_all(&data).unwrap());
        let mut back = Vec::new();
        c.read_to_end(&mut back).unwrap();
        sender.join().unwrap();
        assert_eq!(back.len(), 3_000_000);
        assert!(back.iter().enumerate().all(|(i, b)| *b == (i % 251) as u8));
        server.join().unwrap();
        stop.store(true, Ordering::SeqCst);
        t.join().unwrap();
    }

    #[test]
    fn no_gateway_closes_the_connection() {
        let sock = temp_sock("none");
        let (port, stop, t) = start(&sock, 4, Duration::from_secs(30));
        let mut c = dial(port);
        let mut buf = [0u8; 8];
        assert_eq!(c.read(&mut buf).unwrap_or(0), 0);
        stop.store(true, Ordering::SeqCst);
        t.join().unwrap();
    }

    #[test]
    fn a_connection_over_the_limit_is_closed_and_the_others_go_on() {
        let sock = temp_sock("limit");
        let gateway = UnixListener::bind(&sock).unwrap();
        let (port, stop, t) = start(&sock, 2, Duration::from_secs(30));
        let accepted = std::thread::spawn(move || {
            let mut held = Vec::new();
            for _ in 0..2 {
                held.push(gateway.accept().unwrap().0);
            }
            held
        });
        let mut a = dial(port);
        let mut b = dial(port);
        let held = accepted.join().unwrap();
        // Both are live, so the third is closed unanswered.
        let mut c = dial(port);
        let mut buf = [0u8; 8];
        assert_eq!(c.read(&mut buf).unwrap_or(0), 0);
        // The first two still work.
        let mut held = held;
        // (Which of the two the gateway accepted first is not known, so both are written to.)
        for h in held.iter_mut() {
            h.write_all(b"x").unwrap();
        }
        a.read_exact(&mut buf[..1]).unwrap();
        b.read_exact(&mut buf[..1]).unwrap();
        drop(held);
        stop.store(true, Ordering::SeqCst);
        t.join().unwrap();
    }

    #[test]
    fn an_idle_connection_is_closed() {
        let sock = temp_sock("idle");
        let gateway = UnixListener::bind(&sock).unwrap();
        let (port, stop, t) = start(&sock, 4, Duration::from_millis(600));
        let _server = std::thread::spawn(move || {
            let (s, _) = gateway.accept().unwrap();
            std::thread::sleep(Duration::from_secs(5));
            drop(s);
        });
        let mut c = dial(port);
        let t0 = Instant::now();
        let mut buf = [0u8; 8];
        assert_eq!(c.read(&mut buf).unwrap_or(0), 0);
        assert!(t0.elapsed() >= Duration::from_millis(500) && t0.elapsed() < Duration::from_secs(4), "{:?}", t0.elapsed());
        stop.store(true, Ordering::SeqCst);
        t.join().unwrap();
    }

    #[test]
    fn stopping_ends_open_connections_promptly() {
        let sock = temp_sock("stop");
        let gateway = UnixListener::bind(&sock).unwrap();
        let (port, stop, t) = start(&sock, 4, Duration::from_secs(300));
        let _server = std::thread::spawn(move || {
            let (s, _) = gateway.accept().unwrap();
            std::thread::sleep(Duration::from_secs(10));
            drop(s);
        });
        let mut c = dial(port);
        std::thread::sleep(Duration::from_millis(200));
        let t0 = Instant::now();
        stop.store(true, Ordering::SeqCst);
        t.join().unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(c.read(&mut buf).unwrap_or(0), 0);
        assert!(t0.elapsed() < Duration::from_secs(6), "{:?}", t0.elapsed());
    }

    #[test]
    fn a_stop_ends_a_stream_that_is_still_arriving_at_once() {
        let sock = temp_sock("stopstream");
        let gateway = UnixListener::bind(&sock).unwrap();
        let (port, stop, t) = start(&sock, 4, Duration::from_secs(300));
        let _server = std::thread::spawn(move || {
            let (mut s, _) = gateway.accept().unwrap();
            while s.write_all(b"data: tick\n\n").is_ok() {
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        let mut c = dial(port);
        let mut buf = [0u8; 64];
        assert!(c.read(&mut buf).unwrap() > 0);
        let t0 = Instant::now();
        stop.store(true, Ordering::SeqCst);
        t.join().unwrap();
        assert!(t0.elapsed() < Duration::from_millis(1500), "{:?}", t0.elapsed());
        // Whatever was in flight is read, and then the end.
        let mut rest = Vec::new();
        let _ = c.read_to_end(&mut rest);
    }

    #[test]
    fn a_client_that_keeps_its_connection_is_sent_the_end_when_the_answer_is_whole() {
        let sock = temp_sock("fin");
        let gateway = UnixListener::bind(&sock).unwrap();
        let (port, stop, t) = start(&sock, 4, Duration::from_secs(30));
        let _server = std::thread::spawn(move || {
            let (mut s, _) = gateway.accept().unwrap();
            let mut b = [0u8; 4];
            s.read_exact(&mut b).unwrap();
            s.write_all(b"answer").unwrap();
        });
        let mut c = dial(port);
        c.write_all(b"ask!").unwrap();
        let t0 = Instant::now();
        let mut got = Vec::new();
        c.read_to_end(&mut got).unwrap(); // EOF with the client's own side still open
        assert_eq!(got, b"answer");
        assert!(t0.elapsed() < Duration::from_secs(3));
        stop.store(true, Ordering::SeqCst);
        t.join().unwrap();
    }
}
