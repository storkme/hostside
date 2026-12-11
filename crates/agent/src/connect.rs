//! Inbound `CONNECT` (`0x28`): opens a bidirectional stream to an allowed
//! guest Unix socket or loopback TCP port, enforcing `H-13`, replies `OK {}`,
//! and transitions one-way into the `tunnel` relay.

use std::ffi::CString;
use std::io;
use std::net::{SocketAddr, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hostside_proto::proto::{self, code, ty, Connect};

use crate::conn::Conn;
use crate::files::{is_in_the_way, open_beneath};
use crate::state::State;
use crate::tunnel;
use crate::vsock::Stream;

/// Maximum `sun_path` length on Linux (`sizeof(sockaddr_un.sun_path) - 1`).
const UNIX_PATH_MAX: usize = 107;
/// Connect timeout for guest loopback TCP targets.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

enum Target {
    Unix(UnixStream),
    Tcp(TcpStream),
}

struct Root<'a> {
    prefix: &'a str,
    /// First path components under `prefix` that are the agent's own (`/run/hostside`; `/run/sb` is its old name, compat(HS-36)).
    reserved: &'a [&'a str],
    dir: &'a Path,
}

/// Handles a `CONNECT` request: validates the target per `H-13`, connects,
/// sends `OK {}`, and transitions into `tunnel::relay`.
pub fn handle(conn: &Arc<Conn>, reader: Stream, req: Connect, state: &State) {
    let target = match (req.unix.as_deref(), req.tcp_port) {
        (Some(path), None) => {
            let roots = [
                Root { prefix: "/run/", reserved: &["hostside", "sb"], dir: Path::new("/run") },
                Root { prefix: "/work/", reserved: &[".sb"], dir: Path::new("/work") },
            ];
            connect_unix(path, &roots, true, CONNECT_TIMEOUT).map(Target::Unix)
        }
        (None, Some(port)) => connect_tcp(port, state).map(Target::Tcp),
        _ => Err((code::BAD_REQUEST, "connect requires exactly one of unix or tcp_port".to_string())),
    };
    let target = match target {
        Ok(t) => t,
        Err((c, msg)) => {
            conn.refuse(c, msg);
            return;
        }
    };
    if conn.send_json(ty::OK, &proto::Ok::default()).is_err() {
        return;
    }
    match target {
        Target::Unix(stream) => tunnel::relay(stream, Arc::clone(conn), reader),
        Target::Tcp(stream) => tunnel::relay(stream, Arc::clone(conn), reader),
    }
}

fn connect_tcp(port: u16, state: &State) -> Result<TcpStream, (&'static str, String)> {
    if port == 0 {
        return Err((code::REFUSED, "connect tcp_port 0 is refused".into()));
    }
    if state.cfg.bridge.map(|a| a.port()) == Some(port) {
        return Err((code::REFUSED, "connect tcp_port matches bridge port".into()));
    }
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let stream = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)
        .map_err(|e| (code::IO_ERROR, format!("connect 127.0.0.1:{port}: {}", e.kind())))?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

fn validate_unix_path<'a>(
    path: &'a str,
    roots: &'a [Root<'a>],
) -> Result<(&'a Root<'a>, &'a str), (&'static str, String)> {
    if path.is_empty() || path.len() > UNIX_PATH_MAX {
        return Err((code::BAD_REQUEST, "unix socket path is empty or too long".into()));
    }
    if !path.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        return Err((code::BAD_REQUEST, "unix socket path must be printable ASCII".into()));
    }
    if !path.starts_with('/') || path.ends_with('/') {
        return Err((code::BAD_REQUEST, "unix socket path must be absolute without trailing slash".into()));
    }
    for seg in path[1..].split('/') {
        if seg.is_empty() || seg == "." {
            return Err((code::BAD_REQUEST, "unix socket path contains empty or '.' component".into()));
        }
        if seg == ".." {
            return Err((code::REFUSED, "unix socket path must not contain '..'".into()));
        }
    }
    for root in roots {
        if let Some(rel) = path.strip_prefix(root.prefix) {
            let first = rel.split('/').next().unwrap_or("");
            if root.reserved.contains(&first) {
                return Err((code::REFUSED, format!("unix socket path under {}{} is refused", root.prefix, first)));
            }
            return Ok((root, rel));
        }
    }
    Err((code::REFUSED, "unix socket path must be under /run/ or /work/".into()))
}

fn connect_unix(
    path: &str,
    roots: &[Root<'_>],
    reject_self_pid: bool,
    timeout: Duration,
) -> Result<UnixStream, (&'static str, String)> {
    let (root, rel) = validate_unix_path(path, roots)?;
    let root_c = CString::new(root.dir.as_os_str().as_encoded_bytes())
        .map_err(|_| (code::BAD_REQUEST, "invalid root path".into()))?;
    let root_fd = unsafe {
        libc::open(root_c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
    };
    if root_fd < 0 {
        let e = io::Error::last_os_error();
        return Err(if e.kind() == io::ErrorKind::NotFound {
            (code::NO_SUCH_FILE, "unix socket root not found".into())
        } else if is_in_the_way(&e) {
            (code::REFUSED, "symlink or non-directory in unix socket root".into())
        } else {
            (code::IO_ERROR, format!("open root: {}", e.kind()))
        });
    }
    let root_fd = unsafe { OwnedFd::from_raw_fd(root_fd) };
    let rel_c = CString::new(rel).map_err(|_| (code::BAD_REQUEST, "unix socket path holds NUL".into()))?;
    let sock_fd = open_beneath(
        root_fd.as_raw_fd(),
        &rel_c,
        libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0,
    )
    .map_err(|e| {
        if is_in_the_way(&e) {
            (code::REFUSED, "symlink or non-directory in unix socket path".into())
        } else if e.kind() == io::ErrorKind::NotFound {
            (code::NO_SUCH_FILE, "unix socket not found".into())
        } else {
            (code::IO_ERROR, format!("open socket path: {}", e.kind()))
        }
    })?;

    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(sock_fd.as_raw_fd(), &mut st) } < 0 {
        let e = io::Error::last_os_error();
        return Err((code::IO_ERROR, format!("stat socket: {}", e.kind())));
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
        return Err((code::REFUSED, "target path is not a unix socket".into()));
    }

    let proc_path = format!("/proc/self/fd/{}", sock_fd.as_raw_fd());
    let stream = connect_unix_timeout(&proc_path, timeout).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            (code::NO_SUCH_FILE, "unix socket not found".into())
        } else {
            (code::IO_ERROR, format!("connect unix socket: {}", e.kind()))
        }
    })?;

    let pid = peer_pid(&stream).map_err(|e| (code::REFUSED, format!("peer cred: {}", e.kind())))?;
    if reject_self_pid && pid == std::process::id() {
        return Err((code::REFUSED, "connect target is the agent itself".into()));
    }
    Ok(stream)
}

/// The longest connect wait honoured; a longer timeout is clamped to it.
const MAX_CONNECT_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);

/// The SO_SNDTIMEO value for `left`, rounded UP to whole microseconds so that
/// a non-zero remainder never becomes {0,0}, which Linux reads as "no timeout".
/// None when nothing is left.
fn timeval_for(left: Duration) -> Option<libc::timeval> {
    if left.is_zero() {
        return None;
    }
    let left = left.min(MAX_CONNECT_TIMEOUT);
    let mut secs = left.as_secs();
    let mut usec = left.subsec_nanos().div_ceil(1000);
    if usec >= 1_000_000 {
        secs += 1;
        usec -= 1_000_000;
    }
    Some(libc::timeval { tv_sec: secs as _, tv_usec: usec as _ })
}

fn connect_unix_timeout(path: &str, timeout: Duration) -> io::Result<UnixStream> {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() > UNIX_PATH_MAX {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "unix path too long"));
    }
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };

    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dst, &src) in addr.sun_path.iter_mut().zip(bytes.iter()) {
        *dst = src as libc::c_char;
    }
    let addr_len = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1;

    // A blocking connect with SO_SNDTIMEO gives up with EINTR when a signal
    // arrives, however much of the timeout is left. Go on waiting for the
    // remainder instead; a zero SO_SNDTIMEO would mean "wait forever", so a
    // used-up deadline is answered here, never handed to the kernel.
    let deadline = Instant::now() + timeout.min(MAX_CONNECT_TIMEOUT);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let Some(tv) = timeval_for(left) else {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "connect timed out"));
        };
        if unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDTIMEO,
                &tv as *const libc::timeval as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        let rc = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                &addr as *const libc::sockaddr_un as *const libc::sockaddr,
                addr_len as libc::socklen_t,
            )
        };
        if rc >= 0 {
            break;
        }
        let e = io::Error::last_os_error();
        match e.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(libc::EAGAIN) => return Err(io::Error::new(io::ErrorKind::TimedOut, "connect timed out")),
            _ => return Err(e),
        }
    }

    let zero = libc::timeval { tv_sec: 0, tv_usec: 0 };
    unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            &zero as *const libc::timeval as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    Ok(UnixStream::from(fd))
}

fn peer_pid(stream: &UnixStream) -> io::Result<u32> {
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    if cred.pid <= 0 {
        return Err(io::Error::other("invalid peer pid"));
    }
    Ok(cred.pid as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener};
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    use hostside_proto::frame::{self, Found};
    use hostside_proto::proto::Error as ProtoError;

    use crate::cmdline::Config;
    use crate::state::Work;

    fn test_state(bridge_port: Option<u16>) -> State {
        let cfg = Config {
            bridge: bridge_port.map(|p| SocketAddr::from(([127, 0, 0, 1], p))),
            ..Config::default()
        };
        State::new(cfg, Work::Rw, Instant::now(), 10)
    }

    fn pair() -> (Arc<Conn>, Stream, Stream) {
        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr()) }, 0);
        let (conn, reader) = Conn::new(Stream::from_raw(fds[0])).unwrap();
        let host = Stream::from_raw(fds[1]);
        (conn, reader, host)
    }

    fn temp_dir(name: &str) -> std::path::PathBuf {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "hostside-connect-{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn read_error(host: &mut Stream) -> ProtoError {
        let Ok(Ok(Found::Frame(t, body))) = frame::read(host) else { panic!("expected error frame") };
        assert_eq!(t, ty::ERROR);
        serde_json::from_slice(&body).unwrap()
    }

    #[test]
    fn valid_unix_socket_round_trip_and_half_close() {
        let dir = temp_dir("unix");
        let run_dir = dir.join("run");
        let work_dir = dir.join("work");
        std::fs::create_dir_all(run_dir.join("bot")).unwrap();
        std::fs::create_dir_all(&work_dir).unwrap();
        let sock_path = run_dir.join("bot/rpc.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let srv = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"hello");
            s.write_all(b"world").unwrap();
            // Wait for client half-close.
            assert_eq!(s.read(&mut buf).unwrap(), 0);
            s.write_all(b"!").unwrap();
        });

        let roots = [
            Root { prefix: "/run/", reserved: &["hostside", "sb"], dir: &run_dir },
            Root { prefix: "/work/", reserved: &[".sb"], dir: &work_dir },
        ];
        // Note: test listener runs in the same process, so pass reject_self_pid = false
        // here; `self_pid_is_refused` tests `reject_self_pid = true` explicitly.
        let stream = connect_unix("/run/bot/rpc.sock", &roots, false, CONNECT_TIMEOUT).unwrap();
        let (conn, reader, mut host) = pair();
        conn.send_json(ty::OK, &proto::Ok::default()).unwrap();

        let relay_t = std::thread::spawn(move || {
            tunnel::relay(stream, conn, reader);
        });

        let Ok(Ok(Found::Frame(t, _))) = frame::read(&mut host) else { panic!("expected ok") };
        assert_eq!(t, ty::OK);

        frame::write(&mut host, ty::TUNNEL_DATA, b"hello").unwrap();
        let Ok(Ok(Found::Frame(t, p))) = frame::read(&mut host) else { panic!("expected data") };
        assert_eq!((t, p.as_slice()), (ty::TUNNEL_DATA, b"world".as_slice()));

        // Half-close from host -> server sees EOF and sends final "!".
        frame::write(&mut host, ty::TUNNEL_FIN, &[]).unwrap();
        let Ok(Ok(Found::Frame(t, p))) = frame::read(&mut host) else { panic!("expected data") };
        assert_eq!((t, p.as_slice()), (ty::TUNNEL_DATA, b"!".as_slice()));
        let Ok(Ok(Found::Frame(t, _))) = frame::read(&mut host) else { panic!("expected fin") };
        assert_eq!(t, ty::TUNNEL_FIN);

        drop(host);
        relay_t.join().unwrap();
        srv.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn valid_tcp_echo_round_trip() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).unwrap();
            s.write_all(&buf[..n]).unwrap();
            s.shutdown(Shutdown::Both).unwrap();
        });

        let state = test_state(Some(1080));
        let (conn, reader, mut host) = pair();
        let h = std::thread::spawn(move || {
            handle(&conn, reader, Connect { unix: None, tcp_port: Some(port) }, &state);
        });

        let Ok(Ok(Found::Frame(t, _))) = frame::read(&mut host) else { panic!("expected ok") };
        assert_eq!(t, ty::OK);
        frame::write(&mut host, ty::TUNNEL_DATA, b"ping-tcp").unwrap();
        let Ok(Ok(Found::Frame(t, p))) = frame::read(&mut host) else { panic!("expected data") };
        assert_eq!((t, p.as_slice()), (ty::TUNNEL_DATA, b"ping-tcp".as_slice()));
        let Ok(Ok(Found::Frame(t, _))) = frame::read(&mut host) else { panic!("expected fin") };
        assert_eq!(t, ty::TUNNEL_FIN);

        drop(host);
        h.join().unwrap();
        srv.join().unwrap();
    }

    #[test]
    fn h13_unix_refusals_and_symlink_escape() {
        let dir = temp_dir("refuse");
        let run_dir = dir.join("run");
        let work_dir = dir.join("work");
        std::fs::create_dir_all(run_dir.join("sb")).unwrap();
        std::fs::create_dir_all(run_dir.join("hostside")).unwrap();
        std::fs::create_dir_all(run_dir.join("bot")).unwrap();
        std::fs::create_dir_all(work_dir.join(".sb")).unwrap();

        let cap_sock = run_dir.join("sb/cap.sock");
        let _cap_listener = UnixListener::bind(&cap_sock).unwrap();

        // Symlink inside /run/bot pointing to /run/sb/cap.sock.
        let link_sock = run_dir.join("bot/evil.sock");
        std::os::unix::fs::symlink(&cap_sock, &link_sock).unwrap();

        // Symlink directory inside /run pointing outside.
        let outside_dir = dir.join("outside");
        std::fs::create_dir_all(&outside_dir).unwrap();
        let out_sock = outside_dir.join("s.sock");
        let _out_listener = UnixListener::bind(&out_sock).unwrap();
        std::os::unix::fs::symlink(&outside_dir, run_dir.join("linkdir")).unwrap();

        // Regular file under /work.
        std::fs::write(work_dir.join("plain.txt"), b"hi").unwrap();

        let roots = [
            Root { prefix: "/run/", reserved: &["hostside", "sb"], dir: &run_dir },
            Root { prefix: "/work/", reserved: &[".sb"], dir: &work_dir },
        ];

        for bad in [
            "/run/hostside/cap.sock",
            "/run/hostside",
            "/run/sb/cap.sock",
            "/run/sb",
            "/work/.sb/x",
            "/work/.sb",
            "/etc/passwd",
            "/tmp/foo.sock",
            "/run/bot/../sb/cap.sock",
            "/run/../etc/passwd",
            "/run/bot/evil.sock",
            "/run/linkdir/s.sock",
            "/work/plain.txt",
        ] {
            let err = connect_unix(bad, &roots, true, CONNECT_TIMEOUT).unwrap_err();
            assert_eq!(err.0, code::REFUSED, "expected REFUSED for {bad}, got {err:?}");
        }

        // Missing socket under allowed root -> NO_SUCH_FILE.
        let err = connect_unix("/run/bot/missing.sock", &roots, true, CONNECT_TIMEOUT).unwrap_err();
        assert_eq!(err.0, code::NO_SUCH_FILE);

        // Malformed request combinations -> BAD_REQUEST.
        let state = test_state(Some(1080));
        for req in [
            Connect { unix: None, tcp_port: None },
            Connect { unix: Some("/run/bot/rpc.sock".into()), tcp_port: Some(8080) },
            Connect { unix: Some("/run/bot/".into()), tcp_port: None },
            Connect { unix: Some("/run/./bot/rpc.sock".into()), tcp_port: None },
            Connect { unix: Some(format!("/run/{}", "a".repeat(105))), tcp_port: None },
        ] {
            let (conn, reader, mut host) = pair();
            handle(&conn, reader, req, &state);
            assert_eq!(read_error(&mut host).code, code::BAD_REQUEST);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn h13_reserved_tcp_ports_are_refused() {
        let state = test_state(Some(1080));
        for port in [0u16, 1080] {
            let (conn, reader, mut host) = pair();
            handle(&conn, reader, Connect { unix: None, tcp_port: Some(port) }, &state);
            assert_eq!(read_error(&mut host).code, code::REFUSED, "port {port}");
        }
    }

    #[test]
    fn self_pid_is_refused_by_so_peercred() {
        let dir = temp_dir("selfpid");
        let run_dir = dir.join("run");
        let work_dir = dir.join("work");
        std::fs::create_dir_all(run_dir.join("bot")).unwrap();
        std::fs::create_dir_all(&work_dir).unwrap();
        let sock_path = run_dir.join("bot/self.sock");
        let _listener = UnixListener::bind(&sock_path).unwrap();

        let roots = [
            Root { prefix: "/run/", reserved: &["hostside", "sb"], dir: &run_dir },
            Root { prefix: "/work/", reserved: &[".sb"], dir: &work_dir },
        ];
        let err = connect_unix("/run/bot/self.sock", &roots, true, CONNECT_TIMEOUT).unwrap_err();
        assert_eq!(err.0, code::REFUSED);
        assert!(err.1.contains("agent itself"), "{err:?}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn full_backlog_unix_connect_times_out() {
        let dir = temp_dir("backlog");
        let run_dir = dir.join("run");
        let work_dir = dir.join("work");
        std::fs::create_dir_all(run_dir.join("bot")).unwrap();
        std::fs::create_dir_all(&work_dir).unwrap();
        let sock_path = run_dir.join("bot/full.sock");

        // Bind a Unix listener with backlog = 1 and accept nothing.
        let lfd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        assert!(lfd >= 0);
        let _listener = unsafe { OwnedFd::from_raw_fd(lfd) };
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let path_bytes = sock_path.as_os_str().as_encoded_bytes();
        assert!(path_bytes.len() <= UNIX_PATH_MAX);
        for (dst, &src) in addr.sun_path.iter_mut().zip(path_bytes.iter()) {
            *dst = src as libc::c_char;
        }
        let addr_len = std::mem::offset_of!(libc::sockaddr_un, sun_path) + path_bytes.len() + 1;
        assert_eq!(
            unsafe { libc::bind(lfd, &addr as *const libc::sockaddr_un as *const libc::sockaddr, addr_len as libc::socklen_t) },
            0
        );
        assert_eq!(unsafe { libc::listen(lfd, 1) }, 0);

        // Fill the backlog (sk_max_ack_backlog = 1, so >1 pending connections saturate it).
        let mut held = Vec::new();
        let mut last_fill = String::from("none");
        for _ in 0..4 {
            match connect_unix_timeout(sock_path.to_str().unwrap(), Duration::from_millis(50)) {
                Ok(s) => {
                    held.push(s);
                    last_fill = "ok".into();
                }
                Err(e) => {
                    last_fill = format!("{:?} raw_os_error={:?}", e.kind(), e.raw_os_error());
                    break;
                }
            }
        }
        assert!(!held.is_empty(), "fill loop held 0; last attempt: {last_fill}");

        let roots = [
            Root { prefix: "/run/", reserved: &["hostside", "sb"], dir: &run_dir },
            Root { prefix: "/work/", reserved: &[".sb"], dir: &work_dir },
        ];
        let started = Instant::now();
        let err = connect_unix("/run/bot/full.sock", &roots, false, Duration::from_millis(100)).unwrap_err();
        let elapsed = started.elapsed();
        // connect_unix keeps the os error only as the io error kind inside its
        // message string, so that string is what a failure can show.
        let diag = format!(
            "connect_unix returned code {} message {:?}; elapsed {elapsed:?}; fill loop held {}, last attempt: {last_fill}",
            err.0,
            err.1,
            held.len()
        );
        assert_eq!(err.0, code::IO_ERROR, "{diag}");
        assert!(elapsed >= Duration::from_millis(80) && elapsed < Duration::from_secs(2), "{diag}");

        drop(held);
        let _ = std::fs::remove_dir_all(&dir);
    }

    extern "C" fn on_usr1(_: libc::c_int) {}

    // One signalling test at a time: the handler is process-wide, and one
    // test restoring the default disposition while another's signaller still
    // runs would kill the whole test process.
    static SIGNALLING: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct Signalling {
        _only: std::sync::MutexGuard<'static, ()>,
        old: libc::sigaction,
        stop: Arc<std::sync::atomic::AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Signalling {
        fn start() -> Signalling {
            let only = SIGNALLING.lock().unwrap_or_else(|e| e.into_inner());
            let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
            sa.sa_sigaction = on_usr1 as extern "C" fn(libc::c_int) as usize;
            sa.sa_flags = 0;
            let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
            assert_eq!(unsafe { libc::sigaction(libc::SIGUSR1, &sa, &mut old) }, 0);
            let target = unsafe { libc::pthread_self() } as usize;
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let stop2 = stop.clone();
            let thread = std::thread::spawn(move || {
                while !stop2.load(Ordering::Relaxed) {
                    unsafe { libc::pthread_kill(target as libc::pthread_t, libc::SIGUSR1) };
                    std::thread::sleep(Duration::from_millis(5));
                }
            });
            Signalling { _only: only, old, stop, thread: Some(thread) }
        }
    }

    impl Drop for Signalling {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
            unsafe { libc::sigaction(libc::SIGUSR1, &self.old, std::ptr::null_mut()) };
        }
    }

    fn sndtimeo(fd: &impl AsRawFd) -> (i64, i64) {
        let mut tv: libc::timeval = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::timeval>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDTIMEO,
                &mut tv as *mut libc::timeval as *mut libc::c_void,
                &mut len,
            )
        };
        assert_eq!(rc, 0);
        (tv.tv_sec, tv.tv_usec)
    }

    #[test]
    fn timeval_for_never_gives_zero_unless_expired() {
        let z = |d: Duration| timeval_for(d).map(|t| (t.tv_sec, t.tv_usec));
        assert_eq!(z(Duration::ZERO), None);
        assert_eq!(z(Duration::from_nanos(1)), Some((0, 1)));
        assert_eq!(z(Duration::from_nanos(999)), Some((0, 1)));
        assert_eq!(z(Duration::from_micros(1)), Some((0, 1)));
        assert_eq!(z(Duration::from_nanos(1001)), Some((0, 2)));
        assert_eq!(z(Duration::from_millis(1500)), Some((1, 500_000)));
        assert_eq!(z(Duration::new(1, 999_999_999)), Some((2, 0)));
        assert_eq!(z(Duration::MAX), Some((86_400, 0)));
    }

    #[test]
    fn unix_connect_leaves_the_send_timeout_as_it_always_did() {
        let dir = temp_dir("sndtimeo");
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("ok.sock");
        let _l = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
        let s = connect_unix_timeout(sock_path.to_str().unwrap(), Duration::from_secs(3)).unwrap();
        assert_eq!(sndtimeo(&s), (0, 0), "not interrupted");
        drop(s);

        let _guard = Signalling::start();
        std::thread::sleep(Duration::from_millis(20));
        let s = connect_unix_timeout(sock_path.to_str().unwrap(), Duration::from_secs(3)).unwrap();
        assert_eq!(sndtimeo(&s), (0, 0), "with signals arriving");
        drop(_guard);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unix_connect_goes_on_waiting_after_a_signal() {
        let dir = temp_dir("eintr");
        let sock_path = dir.join("full.sock");
        std::fs::create_dir_all(&dir).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
        // Shrink the backlog to 1 and fill it; nothing accepts.
        assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 1) }, 0);
        let mut held = Vec::new();
        for _ in 0..4 {
            match connect_unix_timeout(sock_path.to_str().unwrap(), Duration::from_millis(50)) {
                Ok(s) => held.push(s),
                Err(_) => break,
            }
        }
        assert!(!held.is_empty());

        // A handler without SA_RESTART: a signal interrupts the connect. The
        // guard restores the old disposition and joins the signaller on every
        // exit path, a failed assert included.
        let _guard = Signalling::start();

        let timeout = Duration::from_millis(300);
        let started = Instant::now();
        let r = connect_unix_timeout(sock_path.to_str().unwrap(), timeout);
        let elapsed = started.elapsed();
        drop(_guard);

        // Signals arrived every 5 ms for the whole wait; the connect must
        // still have waited out its timeout and then reported a timeout.
        let e = r.expect_err("the backlog is full: no connection");
        assert_eq!(e.kind(), io::ErrorKind::TimedOut, "{e:?}");
        assert!(elapsed >= timeout, "elapsed {elapsed:?}");

        drop(held);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
