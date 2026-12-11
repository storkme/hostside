//! Outbound capability Unix-socket listener (`hostside.cap`, `/run/hostside/cap.sock`, `R-8`, `Q-29`).
//!
//! Binds `/run/hostside/cap.sock` (`0600`, owned by the sandbox user, inside `/run/hostside` `0755`
//! root-owned) and relays each accepted connection as a framed byte tunnel (`tunnel::relay`) to
//! host vsock `(sb.cid, sb.cap)` with **no SOCKS5 greeting** (`P-11`).
//!
//! The socket's mode is tidiness, not a wall: any process in the guest can dial vsock
//! `(sb.cid, sb.cap)` itself. Whatever runs in a guest holds that guest's grants (ADR-0004;
//! proposal 0004's in-guest user split, H-14, was withdrawn on 2026-12-01).

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use crate::vsock::{Stream, VMADDR_CID_HOST};

/// Directory holding the agent's capability socket.
pub const CAP_DIR: &str = "/run/hostside";
/// compat(HS-36): the old name of `CAP_DIR`, left as a symlink to it for the release; remove with the compat.
pub const OLD_CAP_DIR: &str = "/run/sb";
/// Guest Unix socket path for outbound capability calls.
pub const CAP_SOCK: &str = "/run/hostside/cap.sock";
/// Maximum concurrent capability connections held at once (matching `bridge::CONNECTIONS`).
pub const CONNECTIONS: usize = 64;
/// The socket's owner: the sandbox user, who runs every non-root command and the boot daemon.
const SANDBOX_UID: u32 = 1000;

pub struct Cap {
    path: PathBuf,
    stop: Arc<AtomicBool>,
}

impl Cap {
    /// Validates/creates `/run/hostside`, binds `/run/hostside/cap.sock` (`0600`, the sandbox user's), and
    /// starts the accept loop dialing `(cid, cap_port)` with no SOCKS5 greeting.
    pub fn start(cid: u32, cap_port: u32) -> io::Result<Cap> {
        crate::init::ensure_owned_dir(CAP_DIR, 0, 0, 0o755, CAP_DIR)?;
        // compat(HS-36): `/run/hostside` still names the same directory, for programs that have its path.
        let _ = std::os::unix::fs::symlink("hostside", OLD_CAP_DIR);
        let dial_cid = if cid == 0 { VMADDR_CID_HOST } else { cid };
        Self::start_with(
            Path::new(CAP_SOCK),
            SANDBOX_UID,
            SANDBOX_UID,
            Arc::new(move || Stream::connect(dial_cid, cap_port)),
        )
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
        Ok(Cap { path: path.to_path_buf(), stop })
    }
}

impl Drop for Cap {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(&self.path);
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

/// Removes any stale socket at `path`, binds a `0600` Unix stream listener (initial node
/// permissions are governed by `init`'s umask, then explicitly set via `chown`/`chmod` after
/// `bind`), and sets owner `uid:gid` and mode `0600`.
fn bind_cap_socket(path: &Path, uid: u32, gid: u32) -> io::Result<UnixListener> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let bytes = path.as_os_str().as_encoded_bytes();
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.is_empty() || bytes.len() >= addr.sun_path.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "cap socket path too long"));
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dst, &src) in addr.sun_path.iter_mut().zip(bytes.iter()) {
        *dst = src as libc::c_char;
    }
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let sock = unsafe { OwnedFd::from_raw_fd(fd) };
    if unsafe { libc::fchmod(sock.as_raw_fd(), 0o600) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let addr_len = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1;
    let rc = unsafe {
        libc::bind(
            sock.as_raw_fd(),
            &addr as *const libc::sockaddr_un as *const libc::sockaddr,
            addr_len as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::listen(sock.as_raw_fd(), CONNECTIONS as libc::c_int) } < 0 {
        let _ = std::fs::remove_file(path);
        return Err(io::Error::last_os_error());
    }
    let cpath = CString::new(bytes).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "cap socket path holds NUL"))?;
    if unsafe { libc::chown(cpath.as_ptr(), uid, gid) } < 0 {
        let e = io::Error::last_os_error();
        let _ = std::fs::remove_file(path);
        return Err(e);
    }
    if unsafe { libc::chmod(cpath.as_ptr(), 0o600) } < 0 {
        let e = io::Error::last_os_error();
        let _ = std::fs::remove_file(path);
        return Err(e);
    }
    Ok(UnixListener::from(sock))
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
            let mut fds = [0i32; 2];
            if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            host_tx.send(Stream::from_raw(fds[1])).map_err(io::Error::other)?;
            Ok(Stream::from_raw(fds[0]))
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
