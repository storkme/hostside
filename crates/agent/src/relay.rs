//! The relay's serving code: a loopback TCP port in front of the capability socket.
//!
//! Shared by two programs. `hostside-gateway-relay` (src/bin/hostside_gateway_relay.rs) is the
//! command, with its arguments and its signals; the guest agent runs the same `serve` in a
//! thread on `127.0.0.1:18787` at boot (`cap.rs`, HS-165), with the defaults below. Its
//! behaviour and limits are documented at the head of the command's file and in docs/cap.md.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Where the guest's agent puts the capability socket (`HOSTSIDE_CAP_SOCK` names it).
#[allow(dead_code)] // the command's; the agent names the socket itself
pub const DEFAULT_SOCK: &str = "/run/hostside/cap.sock";
pub const DEFAULT_MAX_CONNS: usize = 32;
/// Bounds silence on a connection; the gateway's per-capability max_secs decides call length.
pub const DEFAULT_IDLE_SECS: u64 = 330;
/// How often a waiting read looks at the stop flag and the idle clock.
pub const POLL: Duration = Duration::from_millis(250);
/// What a stop waits for the workers to be gone, after every open connection has been shut: the
/// process then exits whatever is left.
pub const STOP_WAIT: Duration = Duration::from_secs(1);
/// After the gateway's answer, what a client still sending is read and dropped for: at most this
/// many bytes (the front takes a body of 16 MiB at most), this long in all, and with no more than
/// this long between two reads.
pub const DRAIN_MAX: u64 = 32 << 20;
pub const DRAIN_TOTAL: Duration = Duration::from_secs(30);
pub const DRAIN_QUIET: Duration = Duration::from_secs(5);


/// What a relay is given: where the socket is, how many connections at once, how long silence lasts.
#[derive(Clone, Debug)]
pub struct Config {
    pub sock: PathBuf,
    pub max_conns: usize,
    pub idle: Duration,
}

impl Config {
    /// The relay's own defaults, towards `sock`: what the command line gives with no option.
    /// (Used by the agent; the command builds its `Config` from its arguments.)
    #[allow(dead_code)]
    pub fn defaults(sock: PathBuf) -> Config {
        Config { sock, max_conns: DEFAULT_MAX_CONNS, idle: Duration::from_secs(DEFAULT_IDLE_SECS) }
    }
}

/// The one address this listens on, and the only one: no argument names another.
pub fn bind_loopback(port: u16) -> io::Result<TcpListener> {
    TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)))
}

/// The connections open now, by number: a clone of each side, so that a stop can close them at once.
type Live = Arc<Mutex<HashMap<u64, (TcpStream, UnixStream)>>>;

/// How the serving code differs between its two users.
#[derive(Clone, Copy)]
pub struct Hooks {
    /// `Some(every)`: the listener is polled, looking at the stop and signal flags between accepts
    /// (the command, which has a signal flag to watch). `None`: the listener blocks in `accept`
    /// and wakes on a stop only when whoever sets the flag also connects to the port (the agent,
    /// which must not wake an idle guest).
    pub poll: Option<Duration>,
    /// Where a line goes: never a byte of what is relayed.
    pub log: fn(&str),
}

#[allow(dead_code)] // the command's; the agent logs its own way
fn log_to_stderr(line: &str) {
    eprintln!("hostside-gateway-relay: {line}");
}

/// The command's: polled every 20 ms, lines to stderr with the program's name.
#[allow(dead_code)] // the command's
pub const COMMAND: Hooks = Hooks { poll: Some(Duration::from_millis(20)), log: log_to_stderr };

/// Accepts until `stop` (or the process's signal flag) is set, then closes every open connection
/// and waits at most `STOP_WAIT` for the workers to be gone. The command's form of `serve_with`.
#[allow(dead_code)] // the command's; the agent calls `serve_with`
pub fn serve(listener: TcpListener, config: Config, stop: Arc<AtomicBool>, signal: Option<&'static AtomicBool>) {
    serve_with(listener, config, stop, signal, COMMAND)
}

/// `serve`, with how it waits for a connection and where it logs given.
pub fn serve_with(listener: TcpListener, config: Config, stop: Arc<AtomicBool>, signal: Option<&'static AtomicBool>, hooks: Hooks) {
    if listener.set_nonblocking(hooks.poll.is_some()).is_err() {
        (hooks.log)("cannot set up the listener");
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
                // A blocking accept is woken by a connection made to stop it.
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                count += 1;
                if live.fetch_add(1, Ordering::SeqCst) >= config.max_conns {
                    live.fetch_sub(1, Ordering::SeqCst);
                    (hooks.log)(&format!("connection {count} closed at the limit of {}", config.max_conns));
                    continue;
                }
                let (held, stop, config, registry) = (Arc::clone(&live), Arc::clone(&stop), config.clone(), Arc::clone(&registry));
                let n = count;
                let spawned = std::thread::Builder::new().spawn(move || {
                    handle(client, n, &config, &stop, signal, &registry, hooks.log);
                    held.fetch_sub(1, Ordering::SeqCst);
                });
                if spawned.is_err() {
                    live.fetch_sub(1, Ordering::SeqCst);
                }
            }
            Err(_) => std::thread::sleep(hooks.poll.unwrap_or(Duration::from_millis(20))),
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

fn handle(client: TcpStream, n: u64, config: &Config, stop: &Arc<AtomicBool>, signal: Option<&'static AtomicBool>, registry: &Live, log: fn(&str)) {
    let up = match UnixStream::connect(&config.sock) {
        Ok(u) => u,
        Err(e) => {
            log(&format!("connection {n}: cannot reach {}: {}", config.sock.display(), e.kind()));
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
            log(&format!("connection {n} closed after {} s without a byte", config.idle.as_secs()));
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
                let quiet = idle_duration(now, ctl.last.load(Ordering::Relaxed));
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

fn idle_duration(now: u64, last: u64) -> u64 {
    now.saturating_sub(last)
}

#[cfg(test)]
mod idle_regression_tests {
    #[test]
    fn future_activity_does_not_underflow() {
        assert_eq!(super::idle_duration(10, 11), 0);
        assert_eq!(super::idle_duration(11, 10), 1);
    }
}
