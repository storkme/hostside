//! `hostside-pty`: guest-side terminal helper for `hostside shell`.
//!
//! Installed at `/usr/local/bin/hostside-pty` in the sandbox image. It
//! `lstat`s the socket's parent directory (`/work`), refusing unless it is a
//! real directory (not a symlink) owned by root with the sticky bit set (or by
//! the helper's own uid and not world-writable without sticky), makes a fresh
//! private `0700` directory `.hostside-XXXXXX` directly inside it with
//! `mkdtemp(3)`, listens on one Unix socket (mode `0600`) inside that
//! directory, prints `hostside-helper ready <PATH>`, accepts exactly one
//! connection, removes its socket and private directory, starts the shell
//! (default `bash -l`) on a new pseudo-terminal, and relays both ways in the
//! wire framing of `frame.rs` (`d` bytes, `w` window size, `x` exit status).
//! When the shell ends it sends the exit status and exits with it; when the
//! connection ends first (or a stop signal arrives) it hangs the shell's
//! process group up (SIGHUP, then SIGKILL after 3 s).

#[path = "../../frame.rs"]
mod frame;

use frame::Frames;
use std::ffi::{CString, OsString};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

const USAGE: &str = "usage: hostside-pty --sock PATH [--rows N] [--cols N] [--wait SECS] [-- CMD...]";

/// First stop signal received (`SIGTERM`, `SIGHUP`, `SIGINT`), or 0.
static STOP_SIG: AtomicI32 = AtomicI32::new(0);
/// Write end of the self-pipe that wakes `poll()` on stop signals and `SIGCHLD`.
static SIG_WAKE_W: AtomicI32 = AtomicI32::new(-1);

extern "C" fn on_stop_signal(sig: libc::c_int) {
    let _ = STOP_SIG.compare_exchange(0, sig, Ordering::SeqCst, Ordering::SeqCst);
    let fd = SIG_WAKE_W.load(Ordering::Relaxed);
    if fd >= 0 {
        let b = sig as u8;
        unsafe {
            libc::write(fd, (&b as *const u8).cast(), 1);
        }
    }
}

extern "C" fn on_sigchld(_sig: libc::c_int) {
    let fd = SIG_WAKE_W.load(Ordering::Relaxed);
    if fd >= 0 {
        let b = 0u8;
        unsafe {
            libc::write(fd, (&b as *const u8).cast(), 1);
        }
    }
}

fn stop_signal() -> i32 {
    STOP_SIG.load(Ordering::SeqCst)
}

fn install_signal(sig: libc::c_int, handler: libc::sighandler_t) -> io::Result<()> {
    let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
    sa.sa_sigaction = handler;
    sa.sa_flags = 0; // no SA_RESTART: syscalls wake on signal
    unsafe {
        libc::sigemptyset(&mut sa.sa_mask);
        if libc::sigaction(sig, &sa, std::ptr::null_mut()) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn open_self_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1 as libc::c_int; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

fn drain_pipe(fd: RawFd) {
    let mut buf = [0u8; 512];
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            break;
        }
    }
}

#[derive(Debug, PartialEq)]
struct Config {
    sock: PathBuf,
    rows: u16,
    cols: u16,
    wait: f64,
    cmd: Vec<String>,
}

#[derive(Debug, PartialEq)]
enum Action {
    Help,
    Run(Config),
}

fn parse_args(args: &[String]) -> Result<Action, String> {
    let sep = args.iter().position(|a| a == "--").unwrap_or(args.len());
    let opt_args = &args[..sep];
    let cmd_args = if sep < args.len() { &args[sep + 1..] } else { &[] };

    let mut sock: Option<PathBuf> = None;
    let mut rows: u16 = 24;
    let mut cols: u16 = 80;
    let mut wait: f64 = 60.0;

    let mut i = 0;
    while i < opt_args.len() {
        let flag = opt_args[i].as_str();
        if flag == "-h" || flag == "--help" {
            return Ok(Action::Help);
        }
        let val = opt_args.get(i + 1).ok_or_else(|| format!("missing value for {flag}"))?;
        match flag {
            "--sock" => sock = Some(PathBuf::from(val)),
            "--rows" => rows = val.parse::<u16>().map_err(|_| format!("bad --rows: {val}"))?,
            "--cols" => cols = val.parse::<u16>().map_err(|_| format!("bad --cols: {val}"))?,
            "--wait" => {
                let w = val.parse::<f64>().map_err(|_| format!("bad --wait: {val}"))?;
                if !w.is_finite() || w < 0.0 {
                    return Err(format!("bad --wait: {val}"));
                }
                wait = w;
            }
            _ => return Err(format!("unknown option: {flag}")),
        }
        i += 2;
    }

    let sock = sock.ok_or_else(|| "missing --sock PATH".to_string())?;
    let cmd = if cmd_args.is_empty() {
        vec!["bash".to_string(), "-l".to_string()]
    } else {
        cmd_args.to_vec()
    };
    Ok(Action::Run(Config { sock, rows, cols, wait, cmd }))
}

fn lstat_path(path: &Path) -> io::Result<libc::stat> {
    let mut c_path = path.as_os_str().as_bytes().to_vec();
    if c_path.contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"));
    }
    c_path.push(0);
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::lstat(c_path.as_ptr().cast::<libc::c_char>(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(st)
}

fn check_parent_stat(st: &libc::stat, euid: libc::uid_t) -> io::Result<()> {
    let ftype = st.st_mode & libc::S_IFMT;
    if ftype == libc::S_IFLNK {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "socket parent directory is a symlink"));
    }
    if ftype != libc::S_IFDIR {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "socket parent directory is not a directory"));
    }
    if st.st_uid == 0 {
        if st.st_mode & libc::S_ISVTX == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "root-owned socket parent directory is not sticky",
            ));
        }
    } else if st.st_uid != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("socket parent directory is owned by uid {}, expected root or {euid}", st.st_uid),
        ));
    } else if (st.st_mode & 0o002) != 0 && (st.st_mode & libc::S_ISVTX) == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "world-writable socket parent directory is not sticky",
        ));
    }
    Ok(())
}

fn check_socket_parent(dir: &Path) -> io::Result<()> {
    let st = lstat_path(dir)?;
    let euid = unsafe { libc::geteuid() };
    check_parent_stat(&st, euid)
}

fn verify_private_dir(priv_dir: &Path) -> io::Result<()> {
    let st = lstat_path(priv_dir)?;
    let ftype = st.st_mode & libc::S_IFMT;
    if ftype == libc::S_IFLNK {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "private socket directory is a symlink"));
    }
    if ftype != libc::S_IFDIR {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "private socket directory is not a directory"));
    }
    let mode = st.st_mode & 0o7777;
    if mode != 0o700 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("private socket directory has mode {mode:04o}, expected 0700"),
        ));
    }
    let euid = unsafe { libc::geteuid() };
    if st.st_uid != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("private socket directory is owned by uid {}, expected {euid}", st.st_uid),
        ));
    }
    Ok(())
}

/// Creates a fresh private `0700` directory `.hostside-XXXXXX` owned by
/// `geteuid()` inside `base_dir` via `mkdtemp(3)` and `lstat`-checks it.
fn make_private_dir(base_dir: &Path) -> io::Result<PathBuf> {
    let template = base_dir.join(".hostside-XXXXXX");
    let mut buf = template.as_os_str().as_bytes().to_vec();
    if buf.contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "socket directory path contains NUL"));
    }
    buf.push(0);

    let old_umask = unsafe { libc::umask(0o077) };
    let ptr = unsafe { libc::mkdtemp(buf.as_mut_ptr().cast::<libc::c_char>()) };
    unsafe { libc::umask(old_umask) };
    if ptr.is_null() {
        return Err(io::Error::last_os_error());
    }

    buf.pop(); // drop trailing NUL
    let priv_dir = PathBuf::from(OsString::from_vec(buf));

    if let Err(e) = verify_private_dir(&priv_dir) {
        let _ = std::fs::remove_dir(&priv_dir);
        return Err(e);
    }
    Ok(priv_dir)
}

fn bind_socket(sock: &Path) -> io::Result<UnixListener> {
    // The socket is 0600 from its first moment.
    let old = unsafe { libc::umask(0o177) };
    let res = UnixListener::bind(sock);
    unsafe { libc::umask(old) };
    res
}

struct SockGuard {
    sock: PathBuf,
    dir: PathBuf,
}

impl Drop for SockGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.sock);
        let _ = std::fs::remove_dir(&self.dir);
    }
}

enum AcceptErr {
    Timeout,
    Stopped(i32),
    Io(io::Error),
}

fn accept_one(listener: &UnixListener, wake_r: RawFd, wait: f64) -> Result<UnixStream, AcceptErr> {
    listener.set_nonblocking(true).map_err(AcceptErr::Io)?;
    let deadline = Instant::now() + Duration::from_secs_f64(wait);
    loop {
        let sig = stop_signal();
        if sig != 0 {
            return Err(AcceptErr::Stopped(sig));
        }
        match listener.accept() {
            Ok((stream, _)) => return Ok(stream),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(AcceptErr::Io(e)),
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(AcceptErr::Timeout);
        }
        let timeout_ms = rem.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
        let mut fds = [
            libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: wake_r, events: libc::POLLIN, revents: 0 },
        ];
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout_ms) };
        if rc < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(AcceptErr::Io(e));
        }
        if fds[1].revents & libc::POLLIN != 0 {
            drain_pipe(wake_r);
        }
    }
}

fn set_winsize(fd: RawFd, rows: u16, cols: u16) {
    let ws = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    unsafe {
        libc::ioctl(fd, libc::TIOCSWINSZ, &ws);
    }
}

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn open_pty() -> io::Result<(OwnedFd, OwnedFd)> {
    let master_fd = unsafe { libc::open(c"/dev/ptmx".as_ptr(), libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
    if master_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let master = unsafe { OwnedFd::from_raw_fd(master_fd) };
    if unsafe { libc::grantpt(master.as_raw_fd()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::unlockpt(master.as_raw_fd()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut num: libc::c_uint = 0;
    if unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCGPTN, &mut num) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let slave_path = CString::new(format!("/dev/pts/{num}")).expect("pty path has no NUL");
    let slave_fd = unsafe { libc::open(slave_path.as_ptr(), libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
    if slave_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let slave = unsafe { OwnedFd::from_raw_fd(slave_fd) };
    Ok((master, slave))
}

fn errno_message(errno: i32) -> &'static [u8] {
    match errno {
        libc::ENOENT => b"No such file or directory",
        libc::EACCES => b"Permission denied",
        libc::ENOEXEC => b"Exec format error",
        libc::ENOTDIR => b"Not a directory",
        libc::EISDIR => b"Is a directory",
        libc::ENOMEM => b"Cannot allocate memory",
        _ => b"exec failed",
    }
}

fn spawn(cmd: &[String], rows: u16, cols: u16, extra_fds: &[RawFd]) -> io::Result<(libc::pid_t, OwnedFd)> {
    let c_args: Vec<CString> = cmd
        .iter()
        .map(|s| CString::new(s.as_bytes()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "command contains NUL")))
        .collect::<io::Result<_>>()?;
    let mut argv_ptrs: Vec<*const libc::c_char> = c_args.iter().map(|s| s.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());
    let err_prefix = format!("hostside-helper: cannot run {}: ", cmd[0]).into_bytes();

    let (master, slave) = open_pty()?;
    set_winsize(slave.as_raw_fd(), rows, cols);

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        // Child: wire stdio to the slave pty, reset signals, and exec.
        let slave_fd = slave.as_raw_fd();
        unsafe {
            libc::close(master.as_raw_fd());
            for &fd in extra_fds {
                if fd >= 3 && fd != slave_fd {
                    libc::close(fd);
                }
            }
            libc::setsid();
            libc::ioctl(slave_fd, libc::TIOCSCTTY, 0 as libc::c_int);
            for target in 0..=2 {
                if slave_fd == target {
                    libc::fcntl(target, libc::F_SETFD, 0);
                } else {
                    libc::dup2(slave_fd, target);
                }
            }
            if slave_fd > 2 {
                libc::close(slave_fd);
            }
            // Rust ignores SIGPIPE by default; a shell must not inherit that or our handlers.
            for sig in [
                libc::SIGPIPE,
                libc::SIGXFSZ,
                libc::SIGINT,
                libc::SIGTERM,
                libc::SIGHUP,
                libc::SIGCHLD,
                libc::SIGQUIT,
            ] {
                libc::signal(sig, libc::SIG_DFL);
            }
            let mut empty: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut empty);
            libc::sigprocmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut());
            libc::execvp(argv_ptrs[0], argv_ptrs.as_ptr());
            let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            let msg = errno_message(err);
            let _ = libc::write(2, err_prefix.as_ptr().cast(), err_prefix.len());
            let _ = libc::write(2, msg.as_ptr().cast(), msg.len());
            let _ = libc::write(2, b"\r\n".as_ptr().cast(), 2);
            libc::_exit(127);
        }
    }
    drop(slave);
    set_nonblocking(master.as_raw_fd())?;
    Ok((pid, master))
}

fn code_of(status: libc::c_int) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        255
    }
}

fn reap(pid: libc::pid_t) -> Option<i32> {
    let mut status: libc::c_int = 0;
    loop {
        let got = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if got == pid {
            return Some(code_of(status));
        }
        if got == 0 {
            return None;
        }
        if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Some(255);
    }
}

fn hang_up(pid: libc::pid_t, master: OwnedFd) -> i32 {
    drop(master);
    for (sig, grace) in [(libc::SIGHUP, Duration::from_secs(3)), (libc::SIGKILL, Duration::from_secs(3))] {
        unsafe {
            libc::killpg(pid, sig);
        }
        let end = Instant::now() + grace;
        while Instant::now() < end {
            if let Some(code) = reap(pid) {
                return code;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    255
}

enum RelayErr {
    Stopped(i32),
    Io(io::Error),
    Frame(String),
}

fn write_all_interruptible(fd: RawFd, mut buf: &[u8]) -> Result<(), RelayErr> {
    while !buf.is_empty() {
        let sig = stop_signal();
        if sig != 0 {
            return Err(RelayErr::Stopped(sig));
        }
        let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(RelayErr::Io(e));
        }
        if n == 0 {
            return Err(RelayErr::Io(io::Error::new(io::ErrorKind::WriteZero, "short write")));
        }
        buf = &buf[n as usize..];
    }
    Ok(())
}

fn send_frame(conn_fd: RawFd, kind: u8, payload: &[u8]) -> Result<(), RelayErr> {
    let wire = frame::frame(kind, payload);
    write_all_interruptible(conn_fd, &wire)
}

fn relay(conn: &UnixStream, pid: libc::pid_t, master: RawFd, wake_r: RawFd) -> Result<Option<i32>, RelayErr> {
    let conn_fd = conn.as_raw_fd();
    let mut to_shell: Vec<u8> = Vec::new();
    let mut frames = Frames::default();
    let mut buf = vec![0u8; 65536];
    let mut held = true; // whether anything still holds the terminal

    loop {
        let sig = stop_signal();
        if sig != 0 {
            return Err(RelayErr::Stopped(sig));
        }
        if let Some(code) = reap(pid) {
            // What the shell wrote last, for at most a second.
            let end = Instant::now() + Duration::from_secs(1);
            while held && Instant::now() < end {
                let mut pfd = libc::pollfd { fd: master, events: libc::POLLIN, revents: 0 };
                let rc = unsafe { libc::poll(&mut pfd, 1, 100) };
                if rc < 0 {
                    if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted && stop_signal() == 0 {
                        continue;
                    }
                    break;
                }
                if rc == 0 || (pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) == 0 {
                    break;
                }
                let n = unsafe { libc::read(master, buf.as_mut_ptr().cast(), buf.len()) };
                if n <= 0 {
                    break;
                }
                // The shell is already reaped; never return Err (which would signal its freed pid).
                if send_frame(conn_fd, frame::DATA, &buf[..n as usize]).is_err() {
                    break;
                }
            }
            return Ok(Some(code));
        }

        let master_events = if held {
            libc::POLLIN | if to_shell.is_empty() { 0 } else { libc::POLLOUT }
        } else {
            0
        };
        let conn_events = if to_shell.len() < 65536 { libc::POLLIN } else { 0 };
        let mut fds = [
            libc::pollfd { fd: if held { master } else { -1 }, events: master_events, revents: 0 },
            libc::pollfd { fd: wake_r, events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: conn_fd, events: conn_events, revents: 0 },
        ];
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), 3, 1000) };
        if rc < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(RelayErr::Io(e));
        }

        if fds[1].revents & libc::POLLIN != 0 {
            drain_pipe(wake_r);
        }

        if held && (fds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
            let n = unsafe { libc::read(master, buf.as_mut_ptr().cast(), buf.len()) };
            if n > 0 {
                send_frame(conn_fd, frame::DATA, &buf[..n as usize])?;
            } else if n == 0 {
                // Nothing holds the terminal: the shell has ended, or has let go of it and runs
                // on. Either way, wait for its end or for the client's (which hangs it up).
                held = false;
                to_shell.clear();
            } else {
                let e = io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::EIO) {
                    held = false;
                    to_shell.clear();
                } else if e.kind() != io::ErrorKind::WouldBlock && e.kind() != io::ErrorKind::Interrupted {
                    return Err(RelayErr::Io(e));
                }
            }
        }

        if held && !to_shell.is_empty() && (fds[0].revents & libc::POLLOUT) != 0 {
            let n = unsafe { libc::write(master, to_shell.as_ptr().cast(), to_shell.len()) };
            if n > 0 {
                to_shell.drain(..n as usize);
            } else if n < 0 {
                let e = io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::EIO) {
                    held = false;
                    to_shell.clear();
                } else if e.kind() != io::ErrorKind::WouldBlock && e.kind() != io::ErrorKind::Interrupted {
                    return Err(RelayErr::Io(e));
                }
            }
        }

        if conn_events != 0 && (fds[2].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
            let n = unsafe { libc::recv(conn_fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n == 0 {
                return Ok(None); // the client went first
            }
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted || e.kind() == io::ErrorKind::WouldBlock {
                    continue;
                }
                return Err(RelayErr::Io(e));
            }
            for (kind, payload) in frames.push(&buf[..n as usize]).map_err(RelayErr::Frame)? {
                if kind == frame::DATA && held {
                    to_shell.extend_from_slice(&payload);
                } else if kind == frame::WINCH && held {
                    if let Some((r, c)) = frame::parse_winch(&payload) {
                        set_winsize(master, r, c);
                    }
                }
            }
        } else if conn_events == 0 && (fds[2].revents & (libc::POLLHUP | libc::POLLERR)) != 0 {
            return Ok(None); // the client closed while input was backpressured
        }
    }
}

fn run(cfg: Config) -> i32 {
    let (wake_r, wake_w) = match open_self_pipe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("hostside-helper: pipe: {e}");
            return 1;
        }
    };
    SIG_WAKE_W.store(wake_w.as_raw_fd(), Ordering::SeqCst);

    let _ = install_signal(libc::SIGPIPE, libc::SIG_IGN);
    for sig in [libc::SIGTERM, libc::SIGHUP, libc::SIGINT] {
        if let Err(e) = install_signal(sig, on_stop_signal as *const () as libc::sighandler_t) {
            eprintln!("hostside-helper: signal {sig}: {e}");
            SIG_WAKE_W.store(-1, Ordering::SeqCst);
            return 1;
        }
    }
    if let Err(e) = install_signal(libc::SIGCHLD, on_sigchld as *const () as libc::sighandler_t) {
        eprintln!("hostside-helper: signal SIGCHLD: {e}");
        SIG_WAKE_W.store(-1, Ordering::SeqCst);
        return 1;
    }

    if cfg.sock.as_os_str().as_bytes().ends_with(b"/") {
        eprintln!("hostside-helper: invalid socket path: {}", cfg.sock.display());
        SIG_WAKE_W.store(-1, Ordering::SeqCst);
        return 1;
    }
    let file_name = match cfg.sock.file_name() {
        Some(n) => n.to_os_string(),
        None => {
            eprintln!("hostside-helper: invalid socket path: {}", cfg.sock.display());
            SIG_WAKE_W.store(-1, Ordering::SeqCst);
            return 1;
        }
    };
    let base_dir = cfg.sock.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    if let Err(e) = check_socket_parent(base_dir) {
        eprintln!("hostside-helper: {}: {e}", base_dir.display());
        SIG_WAKE_W.store(-1, Ordering::SeqCst);
        return 1;
    }
    let priv_dir = match make_private_dir(base_dir) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("hostside-helper: mkdtemp in {}: {e}", base_dir.display());
            SIG_WAKE_W.store(-1, Ordering::SeqCst);
            return 1;
        }
    };
    let actual_sock = priv_dir.join(file_name);
    let sock_guard = SockGuard { sock: actual_sock.clone(), dir: priv_dir };

    let listener = match bind_socket(&actual_sock) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("hostside-helper: bind {}: {e}", actual_sock.display());
            drop(sock_guard);
            SIG_WAKE_W.store(-1, Ordering::SeqCst);
            return 1;
        }
    };

    println!("{} {}", frame::READY, actual_sock.display());
    let _ = io::stdout().flush();

    let conn = match accept_one(&listener, wake_r.as_raw_fd(), cfg.wait) {
        Ok(c) => c,
        Err(AcceptErr::Timeout) => {
            eprintln!("hostside-helper: nobody connected within {} s", cfg.wait);
            drop(listener);
            drop(sock_guard);
            SIG_WAKE_W.store(-1, Ordering::SeqCst);
            return 124;
        }
        Err(AcceptErr::Stopped(sig)) => {
            eprintln!("hostside-helper: stopped by signal {sig} before anyone connected");
            drop(listener);
            drop(sock_guard);
            SIG_WAKE_W.store(-1, Ordering::SeqCst);
            return 128 + sig;
        }
        Err(AcceptErr::Io(e)) => {
            eprintln!("hostside-helper: accept: {e}");
            drop(listener);
            drop(sock_guard);
            SIG_WAKE_W.store(-1, Ordering::SeqCst);
            return 1;
        }
    };
    drop(listener);
    drop(sock_guard);

    if let Err(e) = conn.set_nonblocking(false) {
        eprintln!("hostside-helper: socket: {e}");
        SIG_WAKE_W.store(-1, Ordering::SeqCst);
        return 1;
    }

    let (pid, master) = match spawn(&cfg.cmd, cfg.rows, cfg.cols, &[conn.as_raw_fd(), wake_r.as_raw_fd(), wake_w.as_raw_fd()]) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("hostside-helper: spawn: {e}");
            SIG_WAKE_W.store(-1, Ordering::SeqCst);
            return 1;
        }
    };

    let code = match relay(&conn, pid, master.as_raw_fd(), wake_r.as_raw_fd()) {
        Ok(Some(c)) => {
            let _ = write_all_interruptible(conn.as_raw_fd(), &frame::exit_frame(c));
            drop(master);
            c
        }
        Ok(None) => hang_up(pid, master),
        Err(RelayErr::Stopped(sig)) => {
            eprintln!("hostside-helper: stopped by signal {sig}");
            hang_up(pid, master)
        }
        Err(RelayErr::Io(e)) => {
            eprintln!("hostside-helper: {e}");
            hang_up(pid, master)
        }
        Err(RelayErr::Frame(msg)) => {
            eprintln!("hostside-helper: {msg}");
            hang_up(pid, master)
        }
    };
    drop(conn);
    SIG_WAKE_W.store(-1, Ordering::SeqCst);
    code
}

pub fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse_args(&args) {
        Ok(Action::Help) => {
            println!("{USAGE}");
        }
        Ok(Action::Run(cfg)) => {
            // Check path has no embedded NUL before doing anything else.
            if cfg.sock.as_os_str().as_bytes().contains(&0) {
                eprintln!("hostside-helper: socket path contains NUL");
                std::process::exit(2);
            }
            std::process::exit(run(cfg));
        }
        Err(e) => {
            eprintln!("hostside-helper: {e}");
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt;

    fn s(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn parse_defaults_and_options() {
        let a = parse_args(&s(&["--sock", "/work/abc.sock"])).unwrap();
        assert_eq!(
            a,
            Action::Run(Config {
                sock: PathBuf::from("/work/abc.sock"),
                rows: 24,
                cols: 80,
                wait: 60.0,
                cmd: s(&["bash", "-l"]),
            })
        );

        let a = parse_args(&s(&[
            "--sock",
            "/tmp/x.sock",
            "--rows",
            "40",
            "--cols",
            "120",
            "--wait",
            "1.5",
            "--",
            "sh",
            "-c",
            "echo hi",
        ]))
        .unwrap();
        assert_eq!(
            a,
            Action::Run(Config {
                sock: PathBuf::from("/tmp/x.sock"),
                rows: 40,
                cols: 120,
                wait: 1.5,
                cmd: s(&["sh", "-c", "echo hi"]),
            })
        );

        // Trailing `--` with no command still defaults to bash -l.
        let a = parse_args(&s(&["--sock", "/tmp/x.sock", "--"])).unwrap();
        match a {
            Action::Run(c) => assert_eq!(c.cmd, s(&["bash", "-l"])),
            _ => panic!("expected Run"),
        }

        assert_eq!(parse_args(&s(&["--help"])).unwrap(), Action::Help);
        assert_eq!(parse_args(&s(&["-h"])).unwrap(), Action::Help);
    }

    #[test]
    fn parse_errors() {
        assert!(parse_args(&s(&[])).is_err());
        assert!(parse_args(&s(&["--sock"])).is_err());
        assert!(parse_args(&s(&["--sock", "/tmp/x", "--rows", "nope"])).is_err());
        assert!(parse_args(&s(&["--sock", "/tmp/x", "--cols", "70000"])).is_err());
        assert!(parse_args(&s(&["--sock", "/tmp/x", "--wait", "-1"])).is_err());
        assert!(parse_args(&s(&["--sock", "/tmp/x", "--wait", "NaN"])).is_err());
        assert!(parse_args(&s(&["--sock", "/tmp/x", "--bogus", "1"])).is_err());
    }

    #[test]
    fn wait_status_codes() {
        // Normal exit codes live in bits 8..16 on Linux.
        assert_eq!(code_of(0), 0);
        assert_eq!(code_of(3 << 8), 3);
        assert_eq!(code_of(127 << 8), 127);
        // Signal termination lives in low 7 bits on Linux.
        assert_eq!(code_of(libc::SIGHUP), 128 + libc::SIGHUP);
        assert_eq!(code_of(libc::SIGTERM), 128 + libc::SIGTERM);
        assert_eq!(code_of(libc::SIGKILL), 128 + libc::SIGKILL);
    }

    // umask is process-wide; serialize unit tests that touch it.
    static UMASK_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn fake_stat(mode: libc::mode_t, uid: libc::uid_t) -> libc::stat {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        st.st_mode = mode;
        st.st_uid = uid;
        st
    }

    #[test]
    fn check_parent_stat_enforces_type_owner_and_sticky() {
        // Symlink and regular file are refused.
        let err = check_parent_stat(&fake_stat(libc::S_IFLNK | 0o777, 0), 1000).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
        let err = check_parent_stat(&fake_stat(libc::S_IFREG | 0o644, 0), 1000).unwrap_err();
        assert!(err.to_string().contains("not a directory"), "{err}");

        // Root-owned sticky dir (like /work mode 1777) is accepted for both root and non-root.
        check_parent_stat(&fake_stat(libc::S_IFDIR | 0o1777, 0), 1000).unwrap();
        check_parent_stat(&fake_stat(libc::S_IFDIR | 0o1777, 0), 0).unwrap();

        // Root-owned non-sticky dir is refused for both root and non-root.
        for (mode, euid) in [(0o777, 1000), (0o755, 1000), (0o777, 0), (0o755, 0)] {
            let err = check_parent_stat(&fake_stat(libc::S_IFDIR | mode, 0), euid).unwrap_err();
            assert!(err.to_string().contains("sticky"), "mode {mode:o} euid {euid}: {err}");
        }

        // Foreign non-root owner is always refused, sticky or not.
        for mode in [0o1777, 0o755, 0o700] {
            let err = check_parent_stat(&fake_stat(libc::S_IFDIR | mode, 2000), 1000).unwrap_err();
            assert!(err.to_string().contains("owned by uid 2000"), "mode {mode:o}: {err}");
        }

        // Helper's own uid: private/0755/sticky are accepted; world-writable non-sticky is refused.
        check_parent_stat(&fake_stat(libc::S_IFDIR | 0o700, 1000), 1000).unwrap();
        check_parent_stat(&fake_stat(libc::S_IFDIR | 0o755, 1000), 1000).unwrap();
        check_parent_stat(&fake_stat(libc::S_IFDIR | 0o1777, 1000), 1000).unwrap();
        let err = check_parent_stat(&fake_stat(libc::S_IFDIR | 0o777, 1000), 1000).unwrap_err();
        assert!(err.to_string().contains("sticky"), "{err}");
    }

    #[test]
    fn private_dir_is_0700_and_socket_is_0600() {
        let _lock = UMASK_LOCK.lock().unwrap();
        let base = std::env::temp_dir().join(format!("hs-pty-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir(&base).unwrap();
        std::fs::set_permissions(&base, Permissions::from_mode(0o1700)).unwrap();
        check_socket_parent(&base).unwrap();

        let priv_dir = make_private_dir(&base).unwrap();
        let name = priv_dir.file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with(".hostside-") && name.len() == ".hostside-".len() + 6, "unexpected name: {name}");
        let st = lstat_path(&priv_dir).unwrap();
        assert_eq!(st.st_mode & 0o7777, 0o700, "private dir must be 0700");
        assert_eq!(st.st_uid, unsafe { libc::geteuid() }, "private dir must be owned by euid");

        let sock = priv_dir.join("t.sock");
        {
            let _listener = bind_socket(&sock).unwrap();
            let _guard = SockGuard { sock: sock.clone(), dir: priv_dir.clone() };
            let sock_mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
            assert_eq!(sock_mode, 0o600, "socket must be 0600 from creation");
        }
        assert!(!sock.exists(), "SockGuard unlinks the socket on drop");
        assert!(!priv_dir.exists(), "SockGuard removes the private dir on drop");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn make_private_dir_cleans_up_on_verify_error() {
        let _lock = UMASK_LOCK.lock().unwrap();
        let base = std::env::temp_dir().join(format!("hs-pty-sgid-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir(&base).unwrap();
        if std::fs::set_permissions(&base, Permissions::from_mode(0o2700)).is_ok()
            && (lstat_path(&base).unwrap().st_mode & libc::S_ISGID) != 0
        {
            let err = make_private_dir(&base).unwrap_err();
            assert!(err.to_string().contains("expected 0700"), "unexpected err: {err}");
            assert_eq!(std::fs::read_dir(&base).unwrap().count(), 0, "failed make_private_dir must remove dir");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn check_socket_parent_refuses_symlink_non_dir_and_non_sticky() {
        // It makes directories, so another test's umask (0o177 while a socket
        // is bound) must not be in force: a base made 0600 cannot be entered.
        let _lock = UMASK_LOCK.lock().unwrap();
        let base = std::env::temp_dir().join(format!("hs-pty-sym-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let real = base.join("real");
        let link = base.join("link");
        let file = base.join("file");
        let wide = base.join("wide");
        std::fs::create_dir_all(&real).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        std::fs::write(&file, b"x").unwrap();
        std::fs::create_dir(&wide).unwrap();
        std::fs::set_permissions(&wide, Permissions::from_mode(0o777)).unwrap();

        let err = check_socket_parent(&link).unwrap_err();
        assert!(err.to_string().contains("symlink"), "unexpected err: {err}");
        let err = check_socket_parent(&file).unwrap_err();
        assert!(err.to_string().contains("not a directory"), "unexpected err: {err}");
        let err = check_socket_parent(&wide).unwrap_err();
        assert!(err.to_string().contains("sticky"), "unexpected err: {err}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn accept_times_out_without_pty() {
        let _lock = UMASK_LOCK.lock().unwrap();
        let base = std::env::temp_dir().join(format!("hs-pty-to-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir(&base).unwrap();
        std::fs::set_permissions(&base, Permissions::from_mode(0o1700)).unwrap();
        check_socket_parent(&base).unwrap();
        let priv_dir = make_private_dir(&base).unwrap();
        let sock = priv_dir.join("t.sock");
        let listener = bind_socket(&sock).unwrap();
        let _guard = SockGuard { sock: sock.clone(), dir: priv_dir.clone() };
        let (wake_r, _wake_w) = open_self_pipe().unwrap();
        match accept_one(&listener, wake_r.as_raw_fd(), 0.05) {
            Err(AcceptErr::Timeout) => {}
            Ok(_) => panic!("unexpected connection"),
            Err(AcceptErr::Stopped(s)) => panic!("unexpected signal {s}"),
            Err(AcceptErr::Io(e)) => panic!("unexpected io error {e}"),
        }
        drop(listener);
        drop(_guard);
        assert!(!sock.exists());
        assert!(!priv_dir.exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn drain_send_error_returns_shell_code_without_re_signalling() {
        let (c1, c2) = UnixStream::pair().unwrap();
        let (wake_r, wake_w) = open_self_pipe().unwrap();
        let (pid, master) = spawn(
            &s(&["sh", "-c", "printf 'drain-me\\n'; exit 42"]),
            24,
            80,
            &[c1.as_raw_fd(), c2.as_raw_fd(), wake_r.as_raw_fd(), wake_w.as_raw_fd()],
        )
        .unwrap();
        // Wait for the child to exit WITHOUT reaping it so reap(pid) succeeds on the first check
        // while its output is still buffered in the pty master.
        let mut si: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::waitid(libc::P_PID, pid as libc::id_t, &mut si, libc::WEXITED | libc::WNOWAIT) };
        assert_eq!(rc, 0, "waitid failed: {}", io::Error::last_os_error());
        // Close the peer so send_frame inside the drain loop gets EPIPE.
        drop(c2);
        let res = relay(&c1, pid, master.as_raw_fd(), wake_r.as_raw_fd());
        assert!(matches!(res, Ok(Some(42))), "expected Ok(Some(42)), got {:?}", res.err().map(|_| "Err"));
    }
}
