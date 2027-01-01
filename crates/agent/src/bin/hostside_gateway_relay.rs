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

// What the command's own code and its tests (which reach these through `super::*`) use.
#[allow(unused_imports)]
use std::collections::HashMap;
#[allow(unused_imports)]
use std::io::{self, Read, Write};
#[allow(unused_imports)]
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
#[allow(unused_imports)]
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::ExitCode;
#[allow(unused_imports)]
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
#[allow(unused_imports)]
use std::sync::{Arc, Mutex};
#[allow(unused_imports)]
use std::time::{Duration, Instant};

// The serving code is shared with the guest agent, which runs it on a port of its own.
#[path = "../relay.rs"]
mod relay;
use relay::*;

/// The agent's own limit on connections to that socket (`crates/agent/src/cap.rs`).
const MAX_CONNS_LIMIT: usize = 64;
const MAX_IDLE_SECS: u64 = 3600;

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
    let args = match parse_args(&argv,
        std::env::var("HOSTSIDE_CAP_SOCK").ok().filter(|s| !s.is_empty())) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::path::Path;

    /// A socket's path in a directory of its own, removed when this is dropped.
    struct Sock {
        _dir: tempfile::TempDir,
        path: PathBuf,
    }

    impl std::ops::Deref for Sock {
        type Target = Path;
        fn deref(&self) -> &Path {
            &self.path
        }
    }

    impl AsRef<Path> for Sock {
        fn as_ref(&self) -> &Path {
            &self.path
        }
    }

    fn temp_sock(name: &str) -> Sock {
        let dir = tempfile::Builder::new().prefix(&format!("{name}-")).tempdir().unwrap();
        let path = dir.path().join("cap.sock");
        Sock { _dir: dir, path }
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
