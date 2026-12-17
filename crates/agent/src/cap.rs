//! Outbound capability Unix-socket listener (`hostside.cap`, `/run/hostside/cap.sock`, `R-8`, `Q-29`).
//!
//! Binds `/run/hostside/cap.sock` (`0600`, owned by the sandbox user, inside `/run/hostside` `0755`
//! root-owned) and relays each accepted connection as a framed byte tunnel (`tunnel::relay`) to
//! host vsock `(sb.cid, sb.cap)` with **no SOCKS5 greeting** (`P-11`).
//!
//! The same guest also has `127.0.0.1:18787` (HS-165): the relay's own code (`relay.rs`, the code of
//! `hostside-gateway-relay`) run in a thread with the relay's defaults, towards this socket. A port
//! connection is a client of the socket like any other and counts against its limit.
//!
//! The socket's mode is tidiness, not a wall: any process in the guest can dial vsock
//! `(sb.cid, sb.cap)` itself. Whatever runs in a guest holds that guest's grants (ADR-0004;
//! proposal 0004's in-guest user split, H-14, was withdrawn on 2026-12-01).

use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use crate::relay;
use crate::vsock::{Stream, VMADDR_CID_HOST};

/// Directory holding the agent's capability socket.
pub const CAP_DIR: &str = "/run/hostside";
/// compat(HS-36): the old name of `CAP_DIR`, left as a symlink to it for the release; remove with the compat.
pub const OLD_CAP_DIR: &str = "/run/sb";
/// Guest Unix socket path for outbound capability calls.
pub const CAP_SOCK: &str = "/run/hostside/cap.sock";
/// Maximum concurrent capability connections held at once (matching `bridge::CONNECTIONS`).
pub const CONNECTIONS: usize = 64;
/// The loopback port the agent's relay thread listens on (HS-165). Fixed: no setting names another.
pub const CAP_PORT: u16 = 18787;
/// `HOSTSIDE_CAP_URL`: where a command finds the port.
pub const CAP_URL: &str = "http://127.0.0.1:18787";
/// The relay thread blocks in `accept` (a stop wakes it by connecting) and logs as the agent does.
const RELAY_HOOKS: relay::Hooks = relay::Hooks { poll: None, log: relay_log };

fn relay_log(line: &str) {
    crate::log!("cap port: {line}");
}

/// The socket's owner: the sandbox user, who runs every non-root command and the boot daemon.
const SANDBOX_UID: u32 = 1000;

pub struct Cap {
    path: PathBuf,
    stop: Arc<AtomicBool>,
    /// Where the relay thread listens, once it does: a stop connects here to wake its `accept`.
    tcp: Option<std::net::SocketAddr>,
}

impl Cap {
    /// Validates/creates `/run/hostside`, binds `/run/hostside/cap.sock` (`0600`, the sandbox user's), and
    /// starts the accept loop dialing `(cid, cap_port)` with no SOCKS5 greeting.
    pub fn start(cid: u32, cap_port: u32) -> io::Result<Cap> {
        crate::init::ensure_owned_dir(CAP_DIR, 0, 0, 0o755, CAP_DIR)?;
        // compat(HS-36): `/run/hostside` still names the same directory, for programs that have its path.
        let _ = std::os::unix::fs::symlink("hostside", OLD_CAP_DIR);
        let dial_cid = if cid == 0 { VMADDR_CID_HOST } else { cid };
        Self::start_on(Path::new(CAP_SOCK), CAP_PORT, SANDBOX_UID, SANDBOX_UID, Arc::new(move || Stream::connect(dial_cid, cap_port)))
    }

    /// The socket, then the relay thread on `127.0.0.1:port` towards it. A port that cannot be
    /// bound fails the start and takes the socket node away again.
    fn start_on<F>(path: &Path, port: u16, uid: u32, gid: u32, dial: Arc<F>) -> io::Result<Cap>
    where
        F: Fn() -> io::Result<Stream> + Send + Sync + 'static,
    {
        let mut cap = Self::start_with(path, uid, gid, dial)?;
        match cap.serve_port(port) {
            Ok(()) => Ok(cap),
            Err(e) => {
                drop(cap);
                let _ = std::fs::remove_file(path);
                Err(e)
            }
        }
    }

    /// Runs the relay's serving code in a thread on `127.0.0.1:port`, towards this socket, with the
    /// relay's defaults (32 connections, 330 s idle) and no signals: the agent has its own. It
    /// stops with this `Cap`.
    fn serve_port(&mut self, port: u16) -> io::Result<()> {
        let listener = relay::bind_loopback(port)?;
        self.tcp = Some(listener.local_addr()?);
        let config = relay::Config::defaults(self.path.clone());
        let stop = Arc::clone(&self.stop);
        std::thread::Builder::new()
            .spawn(move || relay::serve_with(listener, config, stop, None, RELAY_HOOKS))
            .map_err(io::Error::other)?;
        Ok(())
    }

    fn start_with<F>(path: &Path, uid: u32, gid: u32, dial: Arc<F>) -> io::Result<Cap>
    where
        F: Fn() -> io::Result<Stream> + Send + Sync + 'static,
    {
        let listener = bind_cap_socket(path, uid, gid)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        std::thread::Builder::new()
            .spawn(move || accept(listener, dial, stopped))
            .map_err(io::Error::other)?;
        Ok(Cap {
            path: path.to_path_buf(),
            stop,
            tcp: None,
        })
    }
}

impl Drop for Cap {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(&self.path);
        if let Some(addr) = self.tcp {
            let _ = std::net::TcpStream::connect(addr);
        }
    }
}

fn accept<F>(listener: UnixListener, dial: Arc<F>, stop: Arc<AtomicBool>)
where
    F: Fn() -> io::Result<Stream> + Send + Sync + 'static,
{
    let live = Arc::new(AtomicUsize::new(0));
    let mut count = 0u64;
    for client in listener.incoming() {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        let Ok(client) = client else { continue };
        if live.fetch_add(1, Ordering::SeqCst) >= CONNECTIONS {
            live.fetch_sub(1, Ordering::SeqCst);
            crate::log!("cap: a connection closed at the cap ({CONNECTIONS})");
            continue;
        }
        count += 1;
        let held = Arc::clone(&live);
        let dial = Arc::clone(&dial);
        let spawned = std::thread::Builder::new().spawn(move || {
            handle(client, &*dial, count);
            held.fetch_sub(1, Ordering::SeqCst);
        });
        if spawned.is_err() {
            live.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

fn handle<F>(client: UnixStream, dial: &F, n: u64)
where
    F: Fn() -> io::Result<Stream>,
{
    let host = match dial() {
        Ok(s) => s,
        Err(e) => {
            crate::log!("cap: connection {n} dial failed: {}", e.kind());
            return;
        }
    };
    crate::log!("cap: connection {n} connected");
    if let Ok((host_w, host_r)) = crate::conn::Conn::new(host) {
        crate::tunnel::relay(client, host_w, host_r);
    }
    crate::log!("cap: connection {n} ended");
}

/// Removes any stale socket at `path`, binds a `0600` Unix stream listener, and sets its owner
/// `uid:gid` and mode `0600`. `UnixListener::bind` makes the node under the process umask; the
/// owner and mode are set on the path once it exists. The kernel backlog is `std`'s (128);
/// `CONNECTIONS` bounds what the accept loop holds open, not what may wait to be accepted.
fn bind_cap_socket(path: &Path, uid: u32, gid: u32) -> io::Result<UnixListener> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(path)?;
    let set = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .and_then(|_| std::os::unix::fs::chown(path, Some(uid), Some(gid)));
    if let Err(e) = set {
        let _ = std::fs::remove_file(path);
        return Err(e);
    }
    Ok(listener)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::Shutdown;
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    use std::sync::mpsc;

    use hostside_proto::frame::{self, Found};
    use hostside_proto::proto::ty;

    fn temp_dir(name: &str) -> PathBuf {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "hostside-gateway-test-{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The port is the relay run by the agent: a request through it reaches what is behind the
    /// socket, and the answer comes back, as through the socket.
    #[test]
    fn a_request_through_the_port_reaches_the_stand_in_behind_the_socket() {
        let dir = temp_dir("port");
        let md = std::fs::metadata(&dir).unwrap();
        let (host_tx, host_rx) = mpsc::channel::<Stream>();
        let host_tx = std::sync::Mutex::new(host_tx);
        let dial = Arc::new(move || {
            let (client, host) = Stream::pair()?;
            host_tx.lock().unwrap().send(host).map_err(io::Error::other)?;
            Ok(client)
        });
        let cap = Cap::start_on(&dir.join("cap.sock"), 0, std::os::unix::fs::MetadataExt::uid(&md), std::os::unix::fs::MetadataExt::gid(&md), dial).unwrap();
        let mut client = std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, cap.tcp.unwrap().port())).unwrap();
        client.set_read_timeout(Some(std::time::Duration::from_secs(10))).unwrap();
        let req = b"GET /_grants HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        client.write_all(req).unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut host = host_rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
        let mut got = Vec::new();
        loop {
            match frame::read(&mut host).unwrap().unwrap() {
                Found::Frame(ty::TUNNEL_DATA, p) => got.extend_from_slice(&p),
                Found::Frame(ty::TUNNEL_FIN, _) => break,
                _ => panic!("unexpected frame"),
            }
        }
        assert_eq!(got, req);
        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        frame::write(&mut host, ty::TUNNEL_DATA, resp).unwrap();
        frame::write(&mut host, ty::TUNNEL_FIN, &[]).unwrap();
        let mut out = Vec::new();
        client.read_to_end(&mut out).unwrap();
        assert_eq!(out, resp);
        drop(cap);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The agent's relay thread blocks in `accept` (no polling): a stop wakes it, and the port
    /// stops listening.
    #[test]
    fn dropping_the_cap_stops_the_blocking_relay() {
        let dir = temp_dir("blocking");
        let md = std::fs::metadata(&dir).unwrap();
        let dial = Arc::new(|| Err(io::Error::other("no host")));
        let cap = Cap::start_on(&dir.join("cap.sock"), 0, std::os::unix::fs::MetadataExt::uid(&md), std::os::unix::fs::MetadataExt::gid(&md), dial).unwrap();
        let addr = cap.tcp.unwrap();
        assert!(std::net::TcpStream::connect(addr).is_ok());
        drop(cap);
        let mut closed = false;
        for _ in 0..200 {
            if std::net::TcpStream::connect(addr).is_err() {
                closed = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        assert!(closed, "the port still listens after the stop");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A port that is taken fails the start and leaves no socket node.
    #[test]
    fn a_taken_port_fails_the_start_and_removes_the_socket() {
        let taken = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = taken.local_addr().unwrap().port();
        let dir = temp_dir("taken");
        let md = std::fs::metadata(&dir).unwrap();
        let sock = dir.join("cap.sock");
        let dial = Arc::new(|| Err(io::Error::other("no host")));
        let r = Cap::start_on(&sock, port, std::os::unix::fs::MetadataExt::uid(&md), std::os::unix::fs::MetadataExt::gid(&md), dial);
        assert!(r.is_err());
        assert!(!sock.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_round_trip_half_close_and_tunnel_rst_over_framed_stream() {
        let dir = temp_dir("relay");
        let sock_dir = dir.join("sb");
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        crate::init::ensure_owned_dir(sock_dir.to_str().unwrap(), uid, gid, 0o755, "test sb").unwrap();
        let sock_path = sock_dir.join("cap.sock");
        // Leave a stale regular file to verify stale removal before bind.
        std::fs::write(&sock_path, b"stale").unwrap();

        let (host_tx, host_rx) = mpsc::channel::<Stream>();
        let dial = Arc::new(move || {
            let (client, host) = Stream::pair()?;
            host_tx.send(host).map_err(io::Error::other)?;
            Ok(client)
        });

        let cap = Cap::start_with(&sock_path, uid, gid, dial).unwrap();
        let md = std::fs::symlink_metadata(&sock_path).unwrap();
        assert!(md.file_type().is_socket());
        assert_eq!(md.uid(), uid);
        assert_eq!(md.gid(), gid);
        assert_eq!(md.mode() & 0o7777, 0o600);

        // 1. Round-trip HTTP/1.1 request + client half-close (TUNNEL_FIN) + response.
        let mut client = UnixStream::connect(&sock_path).unwrap();
        let mut host = host_rx.recv().unwrap();
        let req = b"GET /call/test HTTP/1.1\r\nHost: cap\r\nConnection: close\r\n\r\n";
        client.write_all(req).unwrap();
        client.shutdown(Shutdown::Write).unwrap();

        let mut got_req = Vec::new();
        loop {
            match frame::read(&mut host).unwrap().unwrap() {
                Found::Frame(ty::TUNNEL_DATA, p) => got_req.extend_from_slice(&p),
                Found::Frame(ty::TUNNEL_FIN, p) => {
                    assert!(p.is_empty());
                    break;
                }
                Found::Frame(t, _) => panic!("unexpected frame {t}"),
                Found::Closed => panic!("unexpected close before fin"),
            }
        }
        assert_eq!(got_req, req);

        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        frame::write(&mut host, ty::TUNNEL_DATA, resp).unwrap();
        frame::write(&mut host, ty::TUNNEL_FIN, &[]).unwrap();

        let mut got_resp = Vec::new();
        client.read_to_end(&mut got_resp).unwrap();
        assert_eq!(got_resp, resp);

        // 2. TUNNEL_RST from host tears down guest client stream immediately.
        let mut client2 = UnixStream::connect(&sock_path).unwrap();
        let mut host2 = host_rx.recv().unwrap();
        client2.write_all(b"POST /call/slow HTTP/1.1\r\nHost: cap\r\nContent-Length: 5\r\n\r\n").unwrap();
        let Ok(Ok(Found::Frame(ty::TUNNEL_DATA, _))) = frame::read(&mut host2) else {
            panic!("expected initial request data frame");
        };
        frame::write(&mut host2, ty::TUNNEL_RST, &[]).unwrap();

        // Client read returns EOF (0) promptly without waiting for client write half-close,
        // and writing fails once peer aborted.
        let mut buf = [0u8; 16];
        assert_eq!(client2.read(&mut buf).unwrap(), 0);
        let mut write_err = None;
        for _ in 0..20 {
            if let Err(e) = client2.write_all(b"hello") {
                write_err = Some(e);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(write_err.is_some(), "expected write error after TUNNEL_RST");

        drop(cap);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
