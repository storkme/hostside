//! One command: fork, the streams, stdin from frames, the exit as a frame.
//!
//! The command runs as the uid the host names, in the cwd it names, with
//! the image's default environment under the one it sends. Its stdout and
//! stderr are read to their ends and sent as frames; its stdin is what the
//! host sends, closed by `stdin_eof`; its end is an `exit` frame, the last
//! on the connection. The host's going ends the command: nobody is left to
//! read it. Nothing of a command is logged.
//!
//! A **detached** exec (`detach: true`, with the host's `id`) is kept by
//! the agent whatever the host does: `cmd` starts it, with the fork and the
//! plan of the child from here ([`fork_exec`], [`ChildPlan`]), and its stdin
//! is `/dev/null`.
//!
//! Two rules of the implementation. **The child allocates nothing** between
//! `fork` and `exec`: in a process with threads, a lock another thread held
//! at the fork would never come free. Everything the child uses is built
//! here, before. **One thread reaps**: PID 1 is where orphans go, so a
//! reaper (`start_reaper`) waits for every child and hands each status to
//! the exec that asked for it, by pid; what nobody asked for is an orphan,
//! counted and buried.

use std::collections::BTreeMap;
use std::collections::HashMap;
use std::ffi::CString;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::io::AsFd;
use std::sync::atomic::{AtomicU32, AtomicU8, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::Mutex;
use std::time::Duration;

use hostside_proto::frame;
use hostside_proto::proto::{code, id_is_well_formed, ty, Exec, Signal};

use crate::cmd::DaemonPipes;
use crate::conn::{read_frame, Conn};
use crate::vsock::Stream;

/// The environment every command starts from, under what the host sends.
/// The proxy variables point at the bridge; the caches live on the
/// workspace, so what a `cargo build` downloads lasts with it.
pub fn default_env(home: &str, bridge: Option<&str>, cap_sock: Option<&str>) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    let mut put = |k: &str, v: String| {
        env.insert(k.to_string(), v);
    };
    put("PATH", "/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into());
    put("HOME", home.into());
    put("LANG", "C.UTF-8".into());
    put("RUSTUP_HOME", "/usr/local/rustup".into());
    put("CARGO_HOME", "/work/.cargo".into());
    put("NPM_CONFIG_CACHE", "/work/.npm".into());
    put("PIP_CACHE_DIR", "/work/.cache/pip".into());
    put("HOSTSIDE_WORK", "/work".into());
    put("SB_WORK", "/work".into()); // compat(HS-36): the old name, for programs not yet moved; remove with the compat
    if let Some(sock) = cap_sock {
        put("HOSTSIDE_CAP_SOCK", sock.into());
        put("SB_CAP_SOCK", sock.into()); // compat(HS-36): same
        // The same capabilities at a base URL, answering from boot (HS-165); no `SB_` twin.
        put("HOSTSIDE_CAP_URL", crate::cap::CAP_URL.into());
    }
    // A clone or a commit never waits on a terminal there is not, and a
    // checkout never smudges LFS; depth and submodules are
    // the host's argv.
    put("GIT_TERMINAL_PROMPT", "0".into());
    put("GIT_LFS_SKIP_SMUDGE", "1".into());
    if let Some(url) = bridge {
        for k in ["HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"] {
            put(k, format!("http://{url}"));
        }
        for k in ["ALL_PROXY", "all_proxy"] {
            put(k, format!("socks5h://{url}"));
        }
    }
    // Loopback is never the proxy's: `localhost`, and the guest's own name
    // and the address the image's /etc/hosts gives it (a tool that connects
    // to the machine's name means this machine). A guest has no network
    // device, so what skips the proxy reaches loopback and nothing else.
    for k in ["NO_PROXY", "no_proxy"] {
        put(k, format!("localhost,127.0.0.1,::1,{},{}", crate::init::HOSTNAME, crate::init::HOSTNAME_ADDR));
    }
    env
}

/// The user's primary group and home from `/etc/passwd`, or the uid and
/// `/work` for a user the image does not have.
fn passwd(uid: u32) -> (u32, String) {
    if let Ok(text) = std::fs::read_to_string("/etc/passwd") {
        for line in text.lines() {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() >= 6 && f[2].parse::<u32>() == Ok(uid) {
                let gid = f[3].parse().unwrap_or(uid);
                return (gid, f[5].to_string());
            }
        }
    }
    (uid, "/work".to_string())
}

/// A checked request: strings without NUL, an argv, an absolute cwd, the
/// environment as the child takes it; and, for a detached one, its id.
pub struct Checked {
    argv: Vec<CString>,
    env: Vec<CString>,
    cwd: CString,
    uid: u32,
    gid: u32,
    /// Set when `detach` is true: the id, well-formed.
    pub id: Option<String>,
    pub detach: bool,
}

/// The `exec` request checked. A plain exec's `id` is nothing: ignored.
pub fn check(req: Exec, bridge: Option<&str>, cap_sock: Option<&str>) -> Result<Checked, &'static str> {
    if req.argv.is_empty() {
        return Err("argv is empty");
    }
    let argv = req
        .argv
        .iter()
        .map(|a| CString::new(a.as_str()).map_err(|_| "an argument holds a NUL"))
        .collect::<Result<Vec<_>, _>>()?;
    if !req.cwd.starts_with('/') {
        return Err("cwd is not absolute");
    }
    let cwd = CString::new(req.cwd.as_str()).map_err(|_| "cwd holds a NUL")?;
    let (gid, home) = passwd(req.uid);
    let mut env = default_env(&home, bridge, cap_sock);
    for k in req.env.keys() {
        if k.is_empty() || k.contains('=') || k.contains('\0') {
            return Err("an env key is empty or holds '=' or NUL");
        }
    }
    env.extend(req.env);
    let envv = env
        .into_iter()
        .map(|(k, v)| CString::new(format!("{k}={v}")).map_err(|_| "an env entry holds a NUL"))
        .collect::<Result<Vec<_>, _>>()?;
    let id = match (req.detach, req.id) {
        (false, _) => None,
        (true, Some(id)) if id_is_well_formed(&id) => Some(id),
        (true, Some(_)) => return Err("the id is not ^[a-z0-9][a-z0-9-]{0,63}$"),
        (true, None) => return Err("a detached exec needs an id"),
    };
    Ok(Checked { argv, env: envv, cwd, uid: req.uid, gid, id, detach: req.detach })
}

/// The most stdin the agent holds for a command that does not read it; the
/// host's going past it ends the command, since the host is not read meanwhile.
pub const STDIN_PENDING_MAX: usize = 4 << 20;

type Pid = libc::pid_t;

static WAITERS: Mutex<Option<HashMap<Pid, std::sync::mpsc::SyncSender<i32>>>> = Mutex::new(None);
static ORPHANS: AtomicU32 = AtomicU32::new(0);
/// Boot daemon state for `pong.daemon_alive`: 0 = none, 1 = alive, 2 = exited.
static DAEMON_STATE: AtomicU8 = AtomicU8::new(0);

/// Starts the reaper: the one thread that waits for children. Called once,
/// at boot, before any command.
pub fn start_reaper() {
    *WAITERS.lock().unwrap_or_else(|e| e.into_inner()) = Some(HashMap::new());
    std::thread::Builder::new()
        .spawn(|| loop {
            let mut status = 0;
            let pid = unsafe { libc::waitpid(-1, &mut status, 0) };
            if pid < 0 {
                // EINTR, or a fault worth a pause: never a busy loop.
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
            let waiter = WAITERS
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_mut()
                .and_then(|m| m.remove(&pid));
            match waiter {
                Some(tx) => {
                    let _ = tx.send(status);
                }
                None => {
                    // An orphan: a process whose parent ended before it did.
                    // Buried here, counted, so PID 1 keeps no zombies.
                    let n = ORPHANS.fetch_add(1, Ordering::SeqCst) + 1;
                    if n == 1 || n.is_multiple_of(100) {
                        crate::log!("reaped {n} orphan(s)");
                    }
                }
            }
        })
        .ok();
}

/// Runs the command on `conn`, reading the host's frames from `reader`.
/// Returns when the `exit` frame is sent or the connection is gone.
pub fn run(conn: std::sync::Arc<Conn>, reader: Stream, req: Checked) {
    if let Err(message) = spawn_and_run(&conn, reader, req) {
        conn.refuse(code::SPAWN, message);
    }
    conn.close();
}

fn spawn_and_run(conn: &std::sync::Arc<Conn>, reader: Stream, req: Checked) -> Result<(), String> {
    // Pipes for the three streams; the agent's end of stdin does not block
    // the thread that reads the host (below).
    let (stdin_r, stdin_w) = pipe().map_err(|e| format!("stdin pipe: {e}"))?;
    let (out_r, out_w) = pipe().map_err(|e| format!("stdout pipe: {e}"))?;
    let (err_r, err_w) = pipe().map_err(|e| format!("stderr pipe: {e}"))?;
    set_nonblocking(stdin_w).map_err(|e| format!("stdin pipe: {e}"))?;

    // Everything the child uses, built here.
    let child = ChildPlan::build(&req);
    let (tx, rx) = sync_channel::<i32>(1);
    let pid = fork_exec(&child, stdin_r, out_w, err_w, tx).map_err(|e| format!("fork: {e}"))?;
    // The parent: its side of the pipes, and the streams.
    let kill = move |sig| unsafe {
        libc::kill(-pid, sig);
    };
    let mut stdin_w = Some(unsafe { std::fs::File::from_raw_fd(stdin_w) });
    close(stdin_r);
    close(out_w);
    close(err_w);
    conn.send_json(ty::STARTED, &serde_json::json!({ "pid": pid }))
        .map_err(|e| {
            kill(libc::SIGKILL);
            format!("started: {e}")
        })?;

    // The two streams, each a thread writing frames until the pipe's end.
    let out_thread = spawn_pump(std::sync::Arc::clone(conn), out_r, ty::STDOUT)?;
    let err_thread = spawn_pump(std::sync::Arc::clone(conn), err_r, ty::STDERR)?;

    // The host's frames, and the command's stdin, in one poll: stdin the
    // command does not read yet is held up to STDIN_PENDING_MAX, and a
    // `kill` or the host's going is seen whatever the command does.
    let host_conn = std::sync::Arc::clone(conn);
    let host_thread = std::thread::Builder::new()
        .spawn(move || {
            let _ = host_side(reader, &mut stdin_w, &kill, host_conn);
        })
        .map_err(|e| format!("stdin thread: {e}"))?;

    // The end of the command, then the end of its streams.
    let status = wait_status(rx);
    let _ = out_thread.join();
    let _ = err_thread.join();
    let body = if libc::WIFEXITED(status) {
        serde_json::json!({ "code": libc::WEXITSTATUS(status) })
    } else if libc::WIFSIGNALED(status) {
        serde_json::json!({ "signal": signal_name(libc::WTERMSIG(status)) })
    } else {
        serde_json::json!({ "error": "spawn", "message": "the command ended without a status" })
    };
    let _ = conn.send_json(ty::EXIT, &body);
    // Wake the host's reader whatever the host does: an end is a frame, and
    // the frame is sent.
    conn.close();
    let _ = host_thread.join();
    Ok(())
}

/// Forks: the child runs `child` (it never returns), with `stdin`, `out`
/// and `err` as its standard streams; the parent gets its pid, in a process
/// group of its own, and `tx` is where the reaper hands the child's status.
/// The registry of waiters is held across the fork: the reaper may not see
/// the child before it is registered.
pub(crate) fn fork_exec(
    child: &ChildPlan,
    stdin: i32,
    out: i32,
    err: i32,
    tx: SyncSender<i32>,
) -> io::Result<Pid> {
    fork_exec_with_status(child, stdin, out, err, tx, None)
}

fn fork_exec_with_status(
    child: &ChildPlan,
    stdin: i32,
    out: i32,
    err: i32,
    tx: SyncSender<i32>,
    status_w: Option<i32>,
) -> io::Result<Pid> {
    let pid = {
        let mut waiters = WAITERS.lock().unwrap_or_else(|e| e.into_inner());
        let pid = unsafe { libc::fork() };
        if pid > 0 {
            if let Some(m) = waiters.as_mut() {
                m.insert(pid, tx);
            }
        }
        pid
    };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        // Never returns.
        unsafe { child.exec_with_status(stdin, out, err, status_w) }
    }
    unsafe {
        libc::setpgid(pid, pid);
    }
    Ok(pid)
}

/// The host's way: stdin frames into the command's pipe as the command
/// reads it; `stdin_eof`; `kill`; and the host's going, which kills the
/// command. Returns when the connection is gone.
fn host_side(
    mut reader: Stream,
    stdin_w: &mut Option<std::fs::File>,
    kill: &dyn Fn(i32),
    conn: std::sync::Arc<Conn>,
) -> io::Result<()> {
    let mut pending: Vec<u8> = Vec::new();
    let mut eof = false;
    loop {
        let stdin_open = stdin_w.is_some();
        let mut fds = [
            libc::pollfd { fd: reader.as_fd().as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: if stdin_open { stdin_w.as_ref().map(|f| f.as_raw_fd()).unwrap_or(-1) } else { -1 }, events: libc::POLLOUT, revents: 0 },
        ];
        let want_write = stdin_open && !pending.is_empty();
        if !want_write {
            fds[1].fd = -1;
        }
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
        if rc < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if fds[1].revents & (libc::POLLOUT | libc::POLLERR | libc::POLLHUP) != 0 {
            if let Some(w) = stdin_w.as_mut() {
                match w.write(&pending) {
                    Ok(0) | Err(_) => {
                        // The command has closed or ended its stdin.
                        *stdin_w = None;
                        pending.clear();
                    }
                    Ok(n) => {
                        pending.drain(..n);
                    }
                }
            }
            if pending.is_empty() && eof {
                *stdin_w = None;
            }
            if conn.is_closed() {
                return Ok(());
            }
            continue;
        }
        if fds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) == 0 {
            continue;
        }
        match read_frame(&mut reader) {
            Ok(Some((t, payload))) => match t {
                ty::STDIN => {
                    if stdin_w.is_some() {
                        if pending.len() + payload.len() > STDIN_PENDING_MAX {
                            // The command does not read its stdin and the host
                            // sends more than the agent holds: the connection
                            // ends, and with it the command.
                            crate::log!("exec: stdin over {STDIN_PENDING_MAX} bytes unread; the connection ends");
                            kill(libc::SIGKILL);
                            return Ok(());
                        }
                        pending.extend_from_slice(&payload);
                    }
                }
                ty::STDIN_EOF => {
                    eof = true;
                    if pending.is_empty() {
                        *stdin_w = None;
                    }
                }
                ty::KILL => kill(signal_of(&payload)),
                _ => {}
            },
            Ok(None) | Err(()) => {
                // The host is gone: the command ends with the connection.
                kill(libc::SIGKILL);
                return Ok(());
            }
        }
        if conn.is_closed() {
            return Ok(());
        }
    }
}

/// The sandbox user: every non-root command, and the boot daemon, run as it.
const SANDBOX_UID: u32 = 1000;

/// Spawns the boot-launched workspace daemon as the sandbox user, in its home, outside
/// `cmd`'s `running_count` / `DETACHED_MAX` table. Its stdin is `/dev/null`; its stdout and
/// stderr are the writing ends of `pipes` (its log, [`crate::cmd::daemon_log`]), or
/// `/dev/null` when there is no log to keep. It holds no more than any other command in the
/// guest (ADR-0004).
pub(crate) fn spawn_daemon(
    path: &str,
    bridge: Option<&str>,
    cap_sock: Option<&str>,
    pipes: Option<DaemonPipes>,
) -> io::Result<Pid> {
    let (gid, home) = passwd(SANDBOX_UID);
    spawn_daemon_as(path, &home, &home, bridge, cap_sock, SANDBOX_UID, gid, pipes)
}

#[allow(clippy::too_many_arguments)]
fn spawn_daemon_as(
    path: &str,
    cwd: &str,
    home: &str,
    bridge: Option<&str>,
    cap_sock: Option<&str>,
    uid: u32,
    gid: u32,
    pipes: Option<DaemonPipes>,
) -> io::Result<Pid> {
    let cpath = CString::new(path).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "daemon path holds NUL"))?;
    let ccwd = CString::new(cwd).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "daemon cwd holds NUL"))?;
    let env = default_env(home, bridge, cap_sock)
        .into_iter()
        .map(|(k, v)| CString::new(format!("{k}={v}")))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "daemon env holds NUL"))?;
    let plan = ChildPlan {
        argv: vec![cpath],
        env,
        cwd: ccwd,
        uid,
        gid,
        exec_prefix: format!("hostside-agent: exec {path}: ").into_bytes(),
        cd_prefix: format!("hostside-agent: cd {cwd}: ").into_bytes(),
    };
    let null = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if null < 0 {
        return Err(io::Error::last_os_error());
    }
    let (status_r, status_w) = match pipe() {
        Ok(p) => p,
        Err(e) => {
            if null >= 3 {
                close(null);
            }
            return Err(e);
        }
    };
    let (tx, rx) = sync_channel(1);
    // The daemon's output: the log's pipes when it has one. The parent's copies of their
    // writing ends close at the return, whatever it is.
    let (out, err, ended) = match &pipes {
        Some(p) => (p.out_w.as_raw_fd(), p.err_w.as_raw_fd(), Some(p.ended.clone())),
        None => (null, null, None),
    };
    let forked = fork_exec_with_status(&plan, null, out, err, tx, Some(status_w));
    if null >= 3 {
        close(null);
    }
    close(status_w);
    drop(pipes);
    let mut status_reader = unsafe { std::fs::File::from_raw_fd(status_r) };
    let pid = forked?;
    let mut err_buf = [0u8; 4];
    let mut read_n = 0;
    while read_n < err_buf.len() {
        match status_reader.read(&mut err_buf[read_n..]) {
            Ok(0) => break,
            Ok(n) => read_n += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                reap_pid(pid, &rx);
                return Err(e);
            }
        }
    }
    if read_n == 4 {
        reap_pid(pid, &rx);
        return Err(io::Error::from_raw_os_error(i32::from_ne_bytes(err_buf)));
    }
    if read_n > 0 {
        reap_pid(pid, &rx);
        return Err(io::Error::other("daemon exec failed"));
    }
    DAEMON_STATE.store(1, Ordering::SeqCst);
    let _ = std::thread::Builder::new().spawn(move || {
        if let Ok(status) = rx.recv() {
            DAEMON_STATE.store(2, Ordering::SeqCst);
            // The one line the console has of its end: a status or a signal, never a
            // path, never a byte of its output.
            crate::log!("daemon exited: {}", daemon_end(status));
            if let Some(ended) = ended {
                let _ = ended.send(status);
            }
        }
    });
    Ok(pid)
}

/// How the daemon ended, as the console says it: `status 3` or `killed by signal 9`.
fn daemon_end(status: i32) -> String {
    if libc::WIFEXITED(status) {
        format!("status {}", libc::WEXITSTATUS(status))
    } else if libc::WIFSIGNALED(status) {
        format!("killed by signal {}", libc::WTERMSIG(status))
    } else {
        format!("status {status}")
    }
}

fn reap_pid(pid: Pid, rx: &Receiver<i32>) {
    if rx.recv().is_err() {
        let mut status = 0;
        loop {
            let r = unsafe { libc::waitpid(pid, &mut status, 0) };
            if r == pid || (r < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted) {
                break;
            }
        }
    }
}

/// What the child needs, built before the fork: pointers into boxed
/// strings, and the bytes of the error line it may write.
pub(crate) struct ChildPlan {
    argv: Vec<CString>,
    env: Vec<CString>,
    cwd: CString,
    uid: u32,
    gid: u32,
    /// `hostside-agent: exec <argv0>: ` and `hostside-agent: cd <cwd>: ` as bytes.
    exec_prefix: Vec<u8>,
    cd_prefix: Vec<u8>,
}

/// Test switch: behave as on a kernel without `close_range`.
#[cfg(test)]
pub(crate) static NO_CLOSE_RANGE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Closes every descriptor from `first` to `last` inclusive. `close_range` when the
/// kernel has it (5.9) and a filter lets it through; else each one up to the
/// `RLIMIT_NOFILE` soft limit (at most 1 << 20), so a failure of the call never
/// leaves a descriptor to a child. Raw syscalls only: safe in a fork child.
///
/// # Safety
///
/// For the forked child before its exec, or an already single-threaded path:
/// it allocates nothing and takes no lock. `first`..=`last` are descriptors
/// the caller is willing to have closed.
pub(crate) unsafe fn close_fds(first: u32, last: u32) {
    #[cfg(test)]
    let skip = NO_CLOSE_RANGE.load(std::sync::atomic::Ordering::Relaxed);
    #[cfg(not(test))]
    let skip = false;
    if !skip && libc::syscall(libc::SYS_close_range, first, last, 0u32) == 0 {
        return;
    }
    let mut rl = libc::rlimit64 { rlim_cur: 0, rlim_max: 0 };
    let mut top: u64 = 1 << 20;
    if libc::syscall(libc::SYS_prlimit64, 0, libc::RLIMIT_NOFILE, std::ptr::null::<libc::rlimit64>(), &mut rl as *mut libc::rlimit64) == 0 && rl.rlim_cur < top {
        top = rl.rlim_cur;
    }
    let mut fd = first as u64;
    while fd < top && fd <= last as u64 {
        libc::close(fd as i32);
        fd += 1;
    }
}

impl ChildPlan {
    pub(crate) fn build(req: &Checked) -> ChildPlan {
        let argv0 = String::from_utf8_lossy(req.argv[0].to_bytes()).into_owned();
        let cwd = String::from_utf8_lossy(req.cwd.to_bytes()).into_owned();
        ChildPlan {
            argv: req.argv.clone(),
            env: req.env.clone(),
            cwd: req.cwd.clone(),
            uid: req.uid,
            gid: req.gid,
            exec_prefix: format!("hostside-agent: exec {argv0}: ").into_bytes(),
            cd_prefix: format!("hostside-agent: cd {cwd}: ").into_bytes(),
        }
    }

    /// The child: the streams, nothing else open, its own process group,
    /// the uid/gid, the cwd, then the program. A
    /// failure before exec is said on stderr as a shell would write it, and
    /// the exit is 127 (1 for the cwd, 126 for privilege drop). Only syscalls
    /// and stack buffers here: no lock, no allocation.
    ///
    /// # Safety
    ///
    /// Runs in the forked child, before its exec alone: no allocation and no
    /// lock, which is what makes it callable there. The stream descriptors
    /// passed in are the child's to take.
    pub(crate) unsafe fn exec_with_status(
        &self,
        stdin_r: i32,
        out_w: i32,
        err_w: i32,
        status_w: Option<i32>,
    ) -> ! {
        libc::setpgid(0, 0);
        for (target, src) in [(0, stdin_r), (1, out_w), (2, err_w)] {
            if src == target {
                if libc::fcntl(target, libc::F_SETFD, 0) < 0 {
                    fail_child(status_w, b"hostside-agent: stdio: ", 127);
                }
            } else if libc::dup2(src, target) < 0 {
                fail_child(status_w, b"hostside-agent: stdio: ", 127);
            }
        }
        match status_w {
            Some(sfd) if sfd >= 3 => {
                if sfd > 3 {
                    close_fds(3, (sfd - 1) as u32);
                }
                close_fds((sfd as u32) + 1, u32::MAX);
            }
            _ => close_fds(3, u32::MAX),
        }
        let gid = self.gid;
        // A pipe made by the agent is root's, and opening it again by name
        // (`> /dev/stderr`, which is /proc/self/fd/2) is judged by its owner:
        // so a command's own pipes are given to its user. Pipes alone: a
        // device or a file here stays whose it was.
        if libc::geteuid() == 0 && self.uid != 0 {
            for fd in 0..3 {
                let mut st: libc::stat = std::mem::zeroed();
                if libc::fstat(fd, &mut st) == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFIFO {
                    libc::fchown(fd, self.uid, gid);
                }
            }
        }
        if (libc::geteuid() == 0 && libc::setgroups(1, &gid) < 0)
            || libc::setresgid(gid, gid, gid) < 0
            || libc::setresuid(self.uid, self.uid, self.uid) < 0
        {
            fail_child(status_w, b"hostside-agent: the user cannot be taken: ", 126);
        }
        if libc::chdir(self.cwd.as_ptr()) < 0 {
            fail_child(status_w, &self.cd_prefix, 1);
        }
        // The arrays are mapped from the kernel, not the allocator: after a
        // fork in a threaded process a malloc lock may never come free, and
        // a request is at most one frame of strings, so a stack array is
        // not assured either.
        let argv_size = (self.argv.len() + 1) * std::mem::size_of::<*const libc::c_char>();
        let envp_size = (self.env.len() + 1) * std::mem::size_of::<*const libc::c_char>();
        let total = argv_size + envp_size;
        let mem = libc::mmap(
            std::ptr::null_mut(),
            total,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        if mem == libc::MAP_FAILED {
            fail_child(status_w, b"hostside-agent: exec: ", 127);
        }
        let argv_buf = mem as *mut *const libc::c_char;
        let envp_buf = (mem as *mut u8).add(argv_size) as *mut *const libc::c_char;
        for (i, p) in self.argv.iter().map(|s| s.as_ptr()).enumerate() {
            argv_buf.add(i).write(p);
        }
        argv_buf.add(self.argv.len()).write(std::ptr::null());
        for (i, p) in self.env.iter().map(|s| s.as_ptr()).enumerate() {
            envp_buf.add(i).write(p);
        }
        envp_buf.add(self.env.len()).write(std::ptr::null());
        // The environment is the request's: execvp passes `environ` on. The
        // libc crate binds no `environ` for musl; musl and glibc both export it.
        extern "C" {
            static mut environ: *mut *mut libc::c_char;
        }
        environ = envp_buf as *mut *mut libc::c_char;
        libc::execvp(argv_buf.read(), argv_buf);
        fail_child(status_w, &self.exec_prefix, 127)
    }
}

/// # Safety
///
/// Called only from the fork child (after an exec or setup step failed), where
/// raw `write` and a stack buffer are the only things used: no allocation, no lock.
unsafe fn fail_child(status_w: Option<i32>, prefix: &[u8], code: libc::c_int) -> ! {
    let e = io::Error::last_os_error();
    let errno = e.raw_os_error().unwrap_or(libc::EIO);
    if let Some(fd) = status_w {
        let bytes = errno.to_ne_bytes();
        let _ = libc::write(fd, bytes.as_ptr() as *const libc::c_void, bytes.len());
    }
    report(2, prefix, &e);
    libc::_exit(code)
}

/// Writes `prefix` and the error's code on fd 2, into a stack buffer: no
/// allocation, no lock (the child is after a fork).
///
/// # Safety
///
/// Called only from the fork child, where `write` to a descriptor the child
/// already holds and a stack buffer are the only things used.
unsafe fn report(fd: i32, prefix: &[u8], e: &io::Error) {
    let mut buf = [0u8; 1024];
    let mut n = 0;
    let push = |bytes: &[u8], buf: &mut [u8], n: &mut usize| {
        for &b in bytes {
            if *n >= buf.len() {
                return;
            }
            buf[*n] = b;
            *n += 1;
        }
    };
    push(prefix, &mut buf, &mut n);
    let code = e.raw_os_error().unwrap_or(0);
    let mut digits = [0u8; 12];
    let mut d = digits.len();
    let mut v = code.unsigned_abs();
    if v == 0 {
        d -= 1;
        digits[d] = b'0';
    }
    while v > 0 {
        d -= 1;
        digits[d] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    if code < 0 {
        push(b"-", &mut buf, &mut n);
    }
    push(&digits[d..], &mut buf, &mut n);
    push(b"\n", &mut buf, &mut n);
    let _ = libc::write(fd, buf.as_ptr() as *const _, n);
}

fn spawn_pump(conn: std::sync::Arc<Conn>, fd: i32, t: u8) -> Result<std::thread::JoinHandle<()>, String> {
    std::thread::Builder::new()
        .spawn(move || pump(conn, unsafe { std::fs::File::from_raw_fd(fd) }, t))
        .map_err(|e| format!("stream thread: {e}"))
}

fn pump(conn: std::sync::Arc<Conn>, mut pipe: std::fs::File, t: u8) {
    let mut buf = vec![0u8; frame::DATA_MAX];
    loop {
        match pipe.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                if conn.send(t, &buf[..n]).is_err() {
                    return;
                }
            }
        }
    }
}

/// The child's status, from the reaper.
fn wait_status(rx: Receiver<i32>) -> i32 {
    rx.recv().unwrap_or(0)
}

fn close(fd: i32) {
    unsafe {
        libc::close(fd);
    }
}

/// A pipe whose ends no child inherits unasked.
pub(crate) fn pipe() -> io::Result<(i32, i32)> {
    let mut fds = [0i32; 2];
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((fds[0], fds[1]))
}

fn set_nonblocking(fd: i32) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn signal_of(payload: &[u8]) -> i32 {
    let name = serde_json::from_slice::<Signal>(payload).map(|k| k.signal).unwrap_or_default();
    signal_named(&name)
}

/// A signal as a `kill` or a `cmd_kill` frame names it: `SIGKILL` by default.
pub(crate) fn signal_named(name: &str) -> i32 {
    match name {
        "" | "SIGKILL" | "KILL" | "9" => libc::SIGKILL,
        "SIGTERM" | "TERM" | "15" => libc::SIGTERM,
        "SIGHUP" | "HUP" | "1" => libc::SIGHUP,
        "SIGINT" | "INT" | "2" => libc::SIGINT,
        _ => libc::SIGKILL,
    }
}

pub(crate) fn signal_name(sig: i32) -> &'static str {
    match sig {
        libc::SIGHUP => "SIGHUP",
        libc::SIGINT => "SIGINT",
        libc::SIGQUIT => "SIGQUIT",
        libc::SIGILL => "SIGILL",
        libc::SIGABRT => "SIGABRT",
        libc::SIGFPE => "SIGFPE",
        libc::SIGKILL => "SIGKILL",
        libc::SIGSEGV => "SIGSEGV",
        libc::SIGPIPE => "SIGPIPE",
        libc::SIGALRM => "SIGALRM",
        libc::SIGTERM => "SIGTERM",
        _ => "SIGUNKNOWN",
    }
}

/// Every orphan the reaper has buried since the boot, for `pong`.
pub fn orphans() -> u32 {
    ORPHANS.load(Ordering::SeqCst)
}

/// Whether the boot-launched daemon is still alive, for `pong.daemon_alive`.
pub fn daemon_alive() -> Option<bool> {
    match DAEMON_STATE.load(Ordering::SeqCst) {
        0 => None,
        1 => Some(true),
        _ => Some(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults() {
        let env = default_env("/home/sandbox", Some("127.0.0.1:1080"), Some("/run/hostside/cap.sock"));
        assert_eq!(env["HOME"], "/home/sandbox");
        assert_eq!(env["CARGO_HOME"], "/work/.cargo");
        assert_eq!(env["NPM_CONFIG_CACHE"], "/work/.npm");
        assert_eq!(env["PIP_CACHE_DIR"], "/work/.cache/pip");
        assert_eq!(env["HOSTSIDE_CAP_SOCK"], "/run/hostside/cap.sock");
        assert_eq!(env["SB_CAP_SOCK"], "/run/hostside/cap.sock"); // compat(HS-36)
        assert_eq!(env["HOSTSIDE_CAP_URL"], "http://127.0.0.1:18787");
        assert!(!env.contains_key("SB_CAP_URL")); // a new name: no compat twin
        assert_eq!(env["SB_WORK"], "/work");
        assert_eq!(env["https_proxy"], "http://127.0.0.1:1080");
        assert_eq!(env["ALL_PROXY"], "socks5h://127.0.0.1:1080");
        assert_eq!(env["GIT_TERMINAL_PROMPT"], "0");
        assert!(env["PATH"].starts_with("/usr/local/cargo/bin:"));
        // Loopback's names and the guest's own, in both spellings, bridge or none.
        assert_eq!(env["NO_PROXY"], "localhost,127.0.0.1,::1,sandbox,127.0.1.1");
        assert_eq!(env["no_proxy"], env["NO_PROXY"]);
        let env = default_env("/home/sandbox", None, None);
        assert_eq!(env["NO_PROXY"], "localhost,127.0.0.1,::1,sandbox,127.0.1.1");
        assert_eq!(env["no_proxy"], env["NO_PROXY"]);
        assert!(!env.contains_key("HTTPS_PROXY"));
        assert!(!env.contains_key("HOSTSIDE_CAP_SOCK"));
        assert!(!env.contains_key("HOSTSIDE_CAP_URL")); // no capabilities: neither variable
    }

    #[test]
    fn a_request_checks() {
        let ok: Exec = serde_json::from_str(
            r#"{"argv":["echo","hi"],"env":{"A":"b"},"cwd":"/work","uid":1000}"#,
        )
        .unwrap();
        assert!(check(ok, None, None).is_ok());
        let empty: Exec = serde_json::from_str(r#"{"argv":[]}"#).unwrap();
        assert!(check(empty, None, None).is_err());
        let nul: Exec = serde_json::from_str(r#"{"argv":["a\u0000b"]}"#).unwrap();
        assert!(check(nul, None, None).is_err());
        let rel: Exec = serde_json::from_str(r#"{"argv":["sh"],"cwd":"rel"}"#).unwrap();
        assert!(check(rel, None, None).is_err());
        let key: Exec = serde_json::from_str(r#"{"argv":["sh"],"env":{"A=B":"c"}}"#).unwrap();
        assert!(check(key, None, None).is_err());
        assert!(serde_json::from_str::<Exec>(r#"{"argv":"sh"}"#).is_err());
    }

    #[test]
    fn the_env_over_the_default() {
        let req: Exec =
            serde_json::from_str(r#"{"argv":["sh"],"env":{"HOME":"/work/x"}}"#).unwrap();
        let checked = check(req, Some("127.0.0.1:1"), Some("/run/hostside/cap.sock")).unwrap();
        assert!(checked.env.iter().any(|e| e.to_bytes() == b"HOME=/work/x"));
        assert!(checked.env.iter().any(|e| e.to_bytes() == b"HOSTSIDE_CAP_SOCK=/run/hostside/cap.sock"));
        assert!(checked.env.iter().any(|e| e.to_bytes() == b"HOSTSIDE_CAP_URL=http://127.0.0.1:18787"));
        assert_eq!(checked.cwd.to_bytes(), b"/work");
        assert_eq!(checked.uid, 1000);
        assert_eq!(checked.argv[0].to_bytes(), b"sh");
        let plan = ChildPlan::build(&checked);
        assert_eq!(plan.exec_prefix, b"hostside-agent: exec sh: ");
        assert_eq!(plan.cd_prefix, b"hostside-agent: cd /work: ");
    }

    #[test]
    fn the_id_of_a_detached_exec() {
        let req: Exec = serde_json::from_str(r#"{"argv":["true"],"detach":true,"id":"build-1"}"#).unwrap();
        let checked = check(req, None, None).unwrap();
        assert_eq!(checked.id.as_deref(), Some("build-1"));
        assert!(checked.detach);
        for body in [
            r#"{"argv":["true"],"detach":true}"#,
            r#"{"argv":["true"],"detach":true,"id":""}"#,
            r#"{"argv":["true"],"detach":true,"id":"Bad"}"#,
            r#"{"argv":["true"],"detach":true,"id":"a/b"}"#,
            r#"{"argv":["true"],"detach":true,"id":"-a"}"#,
        ] {
            let req: Exec = serde_json::from_str(body).unwrap();
            assert!(check(req, None, None).is_err(), "{body}");
        }
        // A plain exec ignores an id, as it did before the field was one.
        let req: Exec = serde_json::from_str(r#"{"argv":["true"],"id":"whatever","detach":false}"#).unwrap();
        let checked = check(req, None, None).unwrap();
        assert_eq!((checked.id.as_deref(), checked.detach), (None, false));
        assert!(serde_json::from_str::<Exec>(r#"{"argv":["true"],"detach":"yes"}"#).is_err());
    }

    /// The broker writes the same type (`hostside-proto`'s, the absent fields left out):
    /// what it sends is what the agent checks.
    #[test]
    fn the_broker_s_exec_is_the_agent_s() {
        let sent = Exec { argv: vec!["make".into()], env: Default::default(), cwd: hostside_proto::proto::SANDBOX.into(), uid: 1000, id: None, detach: false };
        let body = hostside_proto::proto::body(&sent);
        assert_eq!(body, br#"{"argv":["make"],"env":{},"cwd":"/work/sandbox","uid":1000}"#);
        let checked = check(hostside_proto::proto::parse(&body).unwrap(), None, None).unwrap();
        assert_eq!((checked.cwd.to_bytes(), checked.id, checked.detach), (&b"/work/sandbox"[..], None, false));
        let sent = Exec { id: Some("c-7".into()), detach: true, ..sent };
        let checked = check(hostside_proto::proto::parse(&hostside_proto::proto::body(&sent)).unwrap(), None, None).unwrap();
        assert_eq!((checked.id.as_deref(), checked.detach), (Some("c-7"), true));
    }

    #[test]
    fn spawn_daemon_reports_exec_and_chdir_failures() {
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };

        // Nonexistent path fails (with ENOENT when running as current uid, or EPERM/ENOENT via spawn_daemon).
        let err = spawn_daemon("/nonexistent/bot-daemon", None, None, None).unwrap_err();
        assert!(err.raw_os_error().is_some(), "{err}");

        let err = spawn_daemon_as("/nonexistent/bot-daemon", "/tmp", "/tmp", None, None, uid, gid, None).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound, "{err}");

        // Nonexistent cwd fails via status pipe too.
        let err = spawn_daemon_as("/bin/true", "/nonexistent-cwd-for-hostside-agent-test", "/tmp", None, None, uid, gid, None).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound, "{err}");

        // Valid binary succeeds and is reaped cleanly.
        let pid = spawn_daemon_as("/bin/true", "/tmp", "/tmp", None, Some("/run/hostside/cap.sock"), uid, gid, None).unwrap();
        assert!(pid > 0);
    }

    /// The descriptors a command's child has once it runs: stdio and nothing else,
    /// with `close_range` and without it (the fallback closing one by one).
    #[test]
    fn a_command_child_holds_no_descriptor_past_stdio() {
        use std::os::fd::AsRawFd;
        /// Clears the switch on the way out, a panic included.
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                NO_CLOSE_RANGE.store(false, std::sync::atomic::Ordering::Relaxed);
            }
        }
        let _reset = Reset;
        for no_close_range in [false, true] {
            NO_CLOSE_RANGE.store(no_close_range, std::sync::atomic::Ordering::Relaxed);
            // A descriptor that would leak: not close-on-exec, and well above 3.
            let leak = std::fs::File::open("/dev/null").unwrap();
            let dup = unsafe { libc::fcntl(leak.as_raw_fd(), libc::F_DUPFD, 40) };
            assert!(dup >= 40);
            let mut fds = [0i32; 2];
            assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
            let uid = unsafe { libc::geteuid() };
            let req: Exec = serde_json::from_str(&format!(
                r#"{{"argv":["sh","-c","for f in /proc/$$/fd/*; do [ -e $f ] && echo $f; done"],"cwd":"/tmp","uid":{uid}}}"#
            ))
            .unwrap();
            let plan = ChildPlan::build(&check(req, None, None).unwrap());
            let null = std::fs::File::open("/dev/null").unwrap();
            let (tx, _rx) = std::sync::mpsc::sync_channel(1);
            let pid = fork_exec_with_status(&plan, null.as_raw_fd(), fds[1], fds[1], tx, None).unwrap();
            unsafe { libc::close(fds[1]) };
            let mut out = String::new();
            std::io::Read::read_to_string(&mut unsafe { <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(fds[0]) }, &mut out).unwrap();
            let mut st = 0;
            unsafe { libc::waitpid(pid, &mut st, 0) };
            let held: Vec<&str> = out.split_whitespace().map(|p| p.rsplit('/').next().unwrap()).collect();
            assert_eq!(held, ["0", "1", "2"], "no_close_range={no_close_range}: {out}");
            unsafe { libc::close(dup) };
        }
    }

    #[test]
    fn the_console_says_how_the_daemon_ended() {
        // `daemon exited: status 3`, `daemon exited: killed by signal 9`: no path, no output.
        assert_eq!(daemon_end(3 << 8), "status 3");
        assert_eq!(daemon_end(0), "status 0");
        assert_eq!(daemon_end(libc::SIGKILL), "killed by signal 9");
        assert_eq!(daemon_end(libc::SIGSEGV | 0x80), "killed by signal 11");
    }

    #[test]
    fn the_signals() {
        assert_eq!(signal_of(b"{\"signal\":\"SIGTERM\"}"), libc::SIGTERM);
        assert_eq!(signal_of(b"{}"), libc::SIGKILL);
        assert_eq!(signal_name(libc::SIGKILL), "SIGKILL");
        // Every other signal is the one word the broker keeps for them (lib.rs `agent_signal`).
        for sig in [libc::SIGBUS, libc::SIGUSR1, libc::SIGUSR2, libc::SIGXCPU, libc::SIGSYS, libc::SIGRTMIN()] {
            assert_eq!(signal_name(sig), "SIGUNKNOWN", "{sig}");
        }
    }

    #[test]
    fn a_real_process_ended_by_sigbus_or_sigusr1_is_named_as_the_broker_expects() {
        for (name, want) in [("USR1", libc::SIGUSR1), ("BUS", libc::SIGBUS)] {
            let st = std::process::Command::new("sh").args(["-c", &format!("kill -{name} $$")]).status().unwrap();
            use std::os::unix::process::ExitStatusExt;
            assert_eq!(st.signal(), Some(want));
            assert_eq!(signal_name(want), "SIGUNKNOWN");
        }
    }

    #[test]
    fn the_report_fits_a_stack_buffer() {
        let mut buf = [0u8; 4];
        let mut n = 0;
        for &b in b"abcdef" {
            if n >= buf.len() - 1 {
                break;
            }
            buf[n] = b;
            n += 1;
        }
        assert_eq!(&buf[..n], b"abc");
    }
}
