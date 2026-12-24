//! The few Linux calls the runner makes that std does not wrap: ownership
//! and modes, a filesystem's free space, the cgroup of a process, a user's
//! uid, and the drop to the proxy's uid in a forked child before its exec
//! (where nothing may allocate or take a lock: everything the child needs is
//! prepared here, in the parent, as plain bytes).

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::RawFd;
use std::path::Path;

pub fn cstr(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a path with a NUL byte"))
}

fn ret(r: libc::c_int) -> io::Result<()> {
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// `chown(2)`: the owner and the group of the file at `path`.
pub fn chown(path: &Path, uid: u32, gid: u32) -> io::Result<()> {
    std::os::unix::fs::chown(path, Some(uid), Some(gid))
}

/// `chown(2)` as the runner makes it: root's work. When the runner is not root (the unit tests,
/// which never start a guest) it is a no-op, so that everything else can be exercised.
pub fn give_to(path: &Path, uid: u32, gid: u32) -> io::Result<()> {
    if is_root() {
        chown(path, uid, gid)?;
    }
    Ok(())
}

/// `fchown(2)` on an open descriptor: the socket the runner hands to a proxy.
pub fn fchown(fd: RawFd, uid: u32, gid: u32) -> io::Result<()> {
    ret(unsafe { libc::fchown(fd, uid, gid) })
}

/// `fchmod(2)` on an open descriptor.
pub fn fchmod(fd: RawFd, mode: u32) -> io::Result<()> {
    ret(unsafe { libc::fchmod(fd, mode as libc::mode_t) })
}

/// `chmod(2)` on the file at `path`.
pub fn chmod(path: &Path, mode: u32) -> io::Result<()> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

/// What `stat(2)` says, as plain numbers.
#[derive(Clone, Copy, Debug)]
pub struct Stat {
    pub dev: u64,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub size: u64,
    /// 512-byte blocks the file holds: a sparse file's real size.
    pub blocks: u64,
    pub kind: Kind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    Other,
}

pub fn stat(path: &Path) -> io::Result<Stat> {
    stat_inner(path, true)
}

pub fn lstat(path: &Path) -> io::Result<Stat> {
    stat_inner(path, false)
}

fn stat_inner(path: &Path, follow: bool) -> io::Result<Stat> {
    let c = cstr(path)?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        if follow {
            libc::stat(c.as_ptr(), &mut st)
        } else {
            libc::lstat(c.as_ptr(), &mut st)
        }
    };
    ret(rc)?;
    Ok(Stat {
        dev: st.st_dev as u64,
        uid: st.st_uid,
        gid: st.st_gid,
        mode: st.st_mode & 0o7777,
        size: st.st_size as u64,
        blocks: st.st_blocks as u64,
        kind: if st.st_mode & libc::S_IFMT == libc::S_IFDIR {
            Kind::Dir
        } else if st.st_mode & libc::S_IFMT == libc::S_IFREG {
            Kind::File
        } else {
            Kind::Other
        },
    })
}

/// The size of `path`'s filesystem in bytes (`f_blocks`), full or not.
pub fn statfs_total(path: &Path) -> io::Result<u64> {
    let c = cstr(path)?;
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    ret(unsafe { libc::statfs(c.as_ptr(), &mut st) })?;
    Ok(st.f_blocks as u64 * st.f_bsize as u64)
}

/// The bytes a unprivileged user can still write on `path`'s filesystem (`f_bavail`).
pub fn statfs_available(path: &Path) -> io::Result<u64> {
    let c = cstr(path)?;
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    ret(unsafe { libc::statfs(c.as_ptr(), &mut st) })?;
    Ok(st.f_bavail as u64 * st.f_bsize as u64)
}

/// The filesystem's magic of `path` (`statfs(2)`): `CGROUP2_SUPER_MAGIC` is 0x63677270.
pub fn statfs_magic(path: &Path) -> io::Result<u64> {
    let c = cstr(path)?;
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    ret(unsafe { libc::statfs(c.as_ptr(), &mut st) })?;
    Ok(st.f_type as u64)
}

pub const CGROUP2_SUPER_MAGIC: u64 = 0x63677270;

/// The cgroup of the calling process on the unified hierarchy: [`parse_own_cgroup`] of
/// the text of its `/proc/self/cgroup`.
pub fn own_cgroup() -> io::Result<String> {
    parse_own_cgroup(&std::fs::read_to_string("/proc/self/cgroup")?)
}

/// The cgroup of a process on the unified hierarchy, from the text of its `/proc/self/cgroup`:
/// the path after `0::`, relative to the cgroup root (`/` becomes the empty string).
/// `NotFound` when there is no `0::` line: the process is on the legacy hierarchy (a line per
/// controller, each with a path of its own), not the unified one.
pub fn parse_own_cgroup(text: &str) -> io::Result<String> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            return Ok(rest.trim_start_matches('/').to_string());
        }
    }
    Err(io::Error::new(io::ErrorKind::NotFound, "no 0:: line in /proc/self/cgroup: the unified hierarchy is not in use"))
}

/// `MemAvailable` of `/proc/meminfo`, in bytes.
pub fn mem_available() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:") {
            let kb: u64 = rest.trim().trim_end_matches("kB").trim().parse().ok()?;
            return Some(kb * 1024);
        }
    }
    None
}

/// The last capability the kernel knows (`/proc/sys/kernel/cap_last_cap`, 40 when it cannot be read).
pub fn cap_last_cap() -> libc::c_int {
    std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")
        .ok()
        .and_then(|t| t.trim().parse().ok())
        .unwrap_or(40)
}

pub fn is_root() -> bool {
    euid() == 0
}

/// The effective uid of this process.
pub fn euid() -> u32 {
    // SAFETY: `geteuid` takes no argument, touches no memory and cannot fail.
    unsafe { libc::geteuid() }
}

/// Whether `/dev/kvm` is there and is a character device. Any error is false.
pub fn kvm_present() -> bool {
    use std::os::unix::fs::FileTypeExt;
    std::fs::metadata("/dev/kvm")
        .map(|m| m.file_type().is_char_device())
        .unwrap_or(false)
}

/// The name as `getpwnam_r` takes it: what is refused here is refused from the text alone, with
/// no look at the host (`hostside-check --off-host` asks it of a name it does not look up).
pub fn user_cstring(name: &str) -> io::Result<CString> {
    CString::new(name).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a NUL in the user name"))
}

/// The uid of a user by name (`getpwnam_r`); a number is taken as itself.
pub fn resolve_uid(name: &str) -> io::Result<u32> {
    if let Ok(n) = name.parse::<u32>() {
        return Ok(n);
    }
    let cname = user_cstring(name)?;
    // SAFETY: `getpwnam_r` fills `pw` and points its string fields into `buf`,
    // both live past the call (a `buf` too small for the entry is ERANGE,
    // never a read past it); `out` is set to `pw` or to null.
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0u8; 4096];
    let mut out: *mut libc::passwd = std::ptr::null_mut();
    let r = unsafe { libc::getpwnam_r(cname.as_ptr(), &mut pw, buf.as_mut_ptr() as *mut libc::c_char, buf.len(), &mut out) };
    if r != 0 {
        return Err(io::Error::from_raw_os_error(r));
    }
    if out.is_null() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("no user named {name}")));
    }
    Ok(pw.pw_uid)
}

/// `RLIMIT_NOFILE` for a proxy child: `(soft, hard)`, the soft one raised to [`PROXY_NOFILE`]
/// within the hard one (which stays as the runner's, the unit's `LimitNOFILE`).
pub const PROXY_NOFILE: u64 = 65_536;

pub fn nofile_for_child() -> io::Result<(u64, u64)> {
    let mut cur = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    ret(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut cur) })?;
    let hard = cur.rlim_max;
    let soft = PROXY_NOFILE.min(hard).max(cur.rlim_cur);
    if soft < 1024 {
        tracing::warn!(soft, hard, "RLIMIT_NOFILE is below 1024: a proxy's tunnels may run out of descriptors");
    }
    Ok((soft, hard))
}

/// The gid of the user `resolve_uid` names: its primary group.
pub fn resolve_gid(name: &str, uid: u32) -> io::Result<u32> {
    // SAFETY: as `resolve_uid` above: `pw` and `buf` outlive the call,
    // `getpwuid_r` points `pw`'s strings into `buf`, and `out` is set to `pw`
    // or to null.
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0u8; 4096];
    let mut out: *mut libc::passwd = std::ptr::null_mut();
    let r = unsafe { libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr() as *mut libc::c_char, buf.len(), &mut out) };
    if r != 0 {
        return Err(io::Error::from_raw_os_error(r));
    }
    if out.is_null() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("no user with uid {uid} ({name})")));
    }
    Ok(pw.pw_gid)
}

/// What a forked child does before it execs the proxy, in this order and
/// with nothing allocated: fd 3 is the listener; `RLIMIT_NOFILE` is set; the
/// cgroup is joined (while still root: its files are root's); the bounding
/// set is emptied; the groups are dropped, then the gid and the uid; whatever
/// capabilities are left are cleared; `no_new_privs`; the parent-death signal
/// (after the uid changed: the kernel clears it on a change of credentials);
/// and if the parent is already gone, the child exits instead.
pub struct ProxyDrop {
    pub uid: u32,
    pub gid: u32,
    /// The listener, already bound by the runner: it becomes fd 3.
    pub fd3: RawFd,
    /// `…/proxies/<id>/cgroup.procs`, as the child opens it.
    pub cgroup_procs: CString,
    /// The runner's pid: the child checks the parent is still this.
    pub parent_pid: libc::pid_t,
    pub cap_last_cap: libc::c_int,
    /// `RLIMIT_NOFILE` for the proxy: every tunnel holds six descriptors and there are 64 at most.
    pub nofile: (u64, u64),
}

impl ProxyDrop {
    /// Runs in the child after the fork: async-signal-safe calls alone. The privileged steps
    /// (the bounding set, the groups, the uid and the gid) are root's work: the runner is root;
    /// the unit tests, which are not, skip them.
    ///
    /// # Safety
    ///
    /// Called in a forked child before its exec (`pre_exec`) alone, where it neither allocates
    /// nor takes a lock; `fd3` and `cgroup_procs` must be valid there.
    pub unsafe fn apply(&self) -> io::Result<()> {
        if self.fd3 == 3 {
            // dup2 to itself would leave close-on-exec set: the listener must survive the exec.
            if libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
        } else {
            let r = libc::dup2(self.fd3, 3);
            if r < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        // The soft limit may rise to the hard one without privilege; the hard one is left.
        let rl = libc::rlimit { rlim_cur: self.nofile.0 as libc::rlim_t, rlim_max: self.nofile.1 as libc::rlim_t };
        if libc::setrlimit(libc::RLIMIT_NOFILE, &rl) < 0 {
            return Err(io::Error::last_os_error());
        }
        // The cgroup while still root: its files are root's.
        self.join_cgroup()?;
        if libc::geteuid() == 0 {
            self.drop_privileges()?;
        }
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::getppid() != self.parent_pid {
            // The parent died before the signal was armed: never run unwatched.
            libc::_exit(127);
        }
        Ok(())
    }

    /// # Safety
    ///
    /// Called from `apply`, in the forked child before its exec alone, where
    /// it neither allocates nor takes a lock; `self.cgroup_procs` is the
    /// runner's own cgroup file.
    unsafe fn join_cgroup(&self) -> io::Result<()> {
        let fd = libc::open(self.cgroup_procs.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let zero = b"0\n";
        let n = libc::write(fd, zero.as_ptr() as *const libc::c_void, zero.len());
        let err = if n < 0 { Some(io::Error::last_os_error()) } else { None };
        libc::close(fd);
        if let Some(e) = err {
            return Err(e);
        }
        if n as usize != zero.len() {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        Ok(())
    }

    /// # Safety
    ///
    /// Called from `apply`, in the forked child before its exec alone, where
    /// it neither allocates nor takes a lock. It lowers the child to the
    /// guest's uid and gid; anywhere else it costs the runner its privilege.
    unsafe fn drop_privileges(&self) -> io::Result<()> {
        for cap in 0..=self.cap_last_cap {
            if libc::prctl(libc::PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0) < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINVAL) {
                    break;
                }
                return Err(err);
            }
        }
        if libc::setgroups(0, std::ptr::null()) < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::setgid(self.gid) < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::setuid(self.uid) < 0 {
            return Err(io::Error::last_os_error());
        }
        #[repr(C)]
        struct CapHeader {
            version: u32,
            pid: libc::c_int,
        }
        #[repr(C)]
        struct CapData {
            effective: u32,
            permitted: u32,
            inheritable: u32,
        }
        let hdr = CapHeader { version: 0x20080522 /* _LINUX_CAPABILITY_VERSION_3 */, pid: 0 };
        let data = [CapData { effective: 0, permitted: 0, inheritable: 0 }, CapData { effective: 0, permitted: 0, inheritable: 0 }];
        // SAFETY: `hdr` and `data` are the `#[repr(C)]` shapes `capset` reads,
        // `data` holds the two sets version 3 is defined with, and this runs in
        // the single-threaded child `apply` was made for.
        if libc::syscall(libc::SYS_capset, &hdr as *const CapHeader, data.as_ptr()) < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// What a forked child does before it execs the jailer: the parent-death
/// signal (SIGKILL), which holds only until the jailer's own `setuid` clears
/// it (a jailer that hangs before that still ends with its runner), and the
/// same check that the parent is still there. Guests are ended by their
/// cgroup: the unit's end (`KillMode=mixed`, once the runner has exited), or the next runner's start.
pub struct JailerDrop {
    pub parent_pid: libc::pid_t,
}

impl JailerDrop {
    /// # Safety
    ///
    /// Called in a forked child before its exec (`pre_exec`) alone: `prctl` and `getppid`.
    pub unsafe fn apply(&self) -> io::Result<()> {
        if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::getppid() != self.parent_pid {
            libc::_exit(127);
        }
        Ok(())
    }
}

/// The uid of a process, from `/proc/<pid>/status`. Under the unit's `ProtectProc=invisible`
/// (and no `CAP_SYS_PTRACE`) another uid's process is not there to read: the caller fails closed.
pub fn proc_uid(pid: u32) -> io::Result<u32> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/status"))?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next().and_then(|u| u.parse().ok()).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no uid"));
        }
    }
    Err(io::Error::new(io::ErrorKind::NotFound, "no Uid line"))
}

// ------------------------------------------------------------------ a socket born private

/// A Unix socket bound at `path` and listening (non-blocking, close-on-exec), its file 0600 from
/// its first instant: the mode is set on the socket before the bind, which gives the new file
/// that mode (less the umask), so nobody but its owner (root, here) can connect before the
/// caller gives it to another owner by its path. (By the path: a socket's own inode is not its
/// file's, so an `fchown` of the descriptor would not move the file.)
pub fn bind_unix_private(path: &Path) -> io::Result<std::os::unix::net::UnixListener> {
    let bytes = path.as_os_str().as_encoded_bytes();
    // 108: `sun_path`'s length on this platform.
    let mut addr = libc::sockaddr_un { sun_family: libc::AF_UNIX as libc::sa_family_t, sun_path: [0; 108] };
    if bytes.is_empty() || bytes.len() >= addr.sun_path.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "a socket path of 1 to 107 bytes"));
    }
    addr.sun_path[..bytes.len()].iter_mut().zip(bytes).for_each(|(slot, byte)| *slot = *byte as libc::c_char);
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let sock = unsafe { OwnedFd::from_raw_fd(fd) };
    fchmod(sock.as_raw_fd(), 0o600)?;
    // Safety: `addr` is a whole sockaddr_un, its path NUL-terminated by the zeroing.
    let bound = unsafe {
        libc::bind(sock.as_raw_fd(), &addr as *const libc::sockaddr_un as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t)
    };
    ret(bound)?;
    if let Err(e) = ret(unsafe { libc::listen(sock.as_raw_fd(), 128) }) {
        let _ = std::fs::remove_file(path);
        return Err(e);
    }
    Ok(std::os::unix::net::UnixListener::from(sock))
}

// ------------------------------------------------------------------ process descriptors

/// A process's descriptor (`pidfd_open(2)`). A signal sent through it reaches the process it was
/// opened for or nobody: never a process that took its pid after it was reaped. It is opened
/// right after the fork, before anything waits for the child (a child not yet waited for keeps
/// its pid, even as a zombie), so it is the child's and no other's.
#[derive(Debug)]
pub struct Pidfd(OwnedFd);

impl Pidfd {
    pub fn open(pid: u32) -> io::Result<Pidfd> {
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0 as libc::c_uint) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Pidfd(unsafe { OwnedFd::from_raw_fd(fd as RawFd) }))
    }

    fn signal(&self, sig: libc::c_int) -> io::Result<()> {
        let r = unsafe {
            libc::syscall(libc::SYS_pidfd_send_signal, self.0.as_raw_fd(), sig, std::ptr::null::<libc::siginfo_t>(), 0 as libc::c_uint)
        };
        if r < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// `SIGKILL`. A process that was reaped already is `ESRCH`, and nobody else is signalled.
    pub fn kill(&self) -> io::Result<()> {
        self.signal(libc::SIGKILL)
    }

    /// Whether the process has not been reaped yet (a zombie counts): while it has not, its pid
    /// is its own and no other process's.
    pub fn unreaped(&self) -> bool {
        self.signal(0).is_ok()
    }
}

// ------------------------------------------------------------------ a socket's peer

/// What `SO_PEERCRED` says of a Unix socket's other end: for a connection the runner made, the
/// process that called `listen` on the socket it reached, as that process was then.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerCred {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

pub fn peer_cred(fd: RawFd) -> io::Result<PeerCred> {
    let mut c = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    ret(unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_PEERCRED, &mut c as *mut libc::ucred as *mut libc::c_void, &mut len) })?;
    Ok(PeerCred { pid: c.pid, uid: c.uid, gid: c.gid })
}

// ------------------------------------------------------------------ a connect as the guest's uid

fn setfsuid(uid: u32) -> u32 {
    unsafe { libc::syscall(libc::SYS_setfsuid, uid) as u32 }
}

fn setfsgid(gid: u32) -> u32 {
    unsafe { libc::syscall(libc::SYS_setfsgid, gid) as u32 }
}

/// The calling thread's filesystem credentials, changed to a guest's until dropped. `setfsuid`,
/// `setfsgid` and `setgroups` are the raw system calls: in the kernel credentials are the
/// thread's, and the raw calls change this thread's alone (glibc's wrappers of `setgroups`
/// would change every thread's). An fsuid that is not 0 also clears the effective set's
/// filesystem capabilities (`CAP_DAC_OVERRIDE`, `CAP_CHOWN`, `CAP_FOWNER`, …), which come back
/// from the permitted set when it is 0 again.
struct GuestFsCreds {
    old_uid: u32,
    old_gid: u32,
    /// Root's supplementary groups, dropped for the walk (a group of root's must not open a
    /// path the guest could not) and given back after; None when not root (the tests, whose
    /// own uid is the guest's).
    groups: Option<Vec<libc::gid_t>>,
}

impl GuestFsCreds {
    fn assume(uid: u32, gid: u32) -> io::Result<GuestFsCreds> {
        let groups = if is_root() {
            let n = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            let mut v = vec![0 as libc::gid_t; n as usize];
            let n = unsafe { libc::getgroups(n, v.as_mut_ptr()) };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            v.truncate(n as usize);
            if unsafe { libc::syscall(libc::SYS_setgroups, 0 as libc::size_t, std::ptr::null::<libc::gid_t>()) } < 0 {
                return Err(io::Error::last_os_error());
            }
            Some(v)
        } else {
            None
        };
        // From here the guard gives back whatever was changed, whichever step fails.
        let mut creds = GuestFsCreds { old_uid: u32::MAX, old_gid: u32::MAX, groups };
        // setfsgid and setfsuid say nothing of a failure: the previous value comes back either
        // way. An invalid id (u32::MAX) changes nothing and answers the current one: the check.
        creds.old_gid = setfsgid(gid);
        if setfsgid(u32::MAX) != gid {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "setfsgid did not take"));
        }
        creds.old_uid = setfsuid(uid);
        if setfsuid(u32::MAX) != uid {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "setfsuid did not take"));
        }
        Ok(creds)
    }
}

impl Drop for GuestFsCreds {
    fn drop(&mut self) {
        if self.old_uid != u32::MAX {
            setfsuid(self.old_uid);
        }
        if self.old_gid != u32::MAX {
            setfsgid(self.old_gid);
        }
        if let Some(g) = &self.groups {
            unsafe { libc::syscall(libc::SYS_setgroups, g.len() as libc::size_t, g.as_ptr()) };
        }
    }
}

/// Connects a Unix stream socket to `name` in the directory `dir`, the path walked and the
/// socket's permission checked **with the guest's filesystem credentials** (`uid`, `gid`, no
/// supplementary groups): a jail's root is the guest's, and whatever it put at `name` (a
/// symlink to another socket of the host's) leads only where the guest's uid could go anyway.
///
/// `dir` itself is opened as root, before the change (`O_PATH`, `O_DIRECTORY`, `O_NOFOLLOW`):
/// the path down to it is root's (the state directory is 0700), so it is the jail's root and
/// nothing else. `name` is then reached through `/proc/self/fd/<dir>/`. The change is the
/// calling thread's alone and undone before this returns, so **the caller runs this on a thread
/// of its own** (`agent::connect` starts one a call), never on a thread that does anything else.
/// The socket is non-blocking (a listener whose backlog is full is `EAGAIN`, not a wait) and
/// close-on-exec; nothing is written to it here.
pub fn connect_unix_as(dir: &Path, name: &std::ffi::OsStr, uid: u32, gid: u32) -> io::Result<OwnedFd> {
    let name_bytes = name.as_encoded_bytes();
    if name_bytes.is_empty() || name_bytes.contains(&b'/') || name_bytes == b"." || name_bytes == b".." {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "a socket's name in its directory"));
    }
    let cdir = cstr(dir)?;
    let dfd = unsafe { libc::open(cdir.as_ptr(), libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if dfd < 0 {
        return Err(io::Error::last_os_error());
    }
    let dfd = unsafe { OwnedFd::from_raw_fd(dfd) };
    let sock = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0) };
    if sock < 0 {
        return Err(io::Error::last_os_error());
    }
    let sock = unsafe { OwnedFd::from_raw_fd(sock) };
    let mut path = format!("/proc/self/fd/{}/", dfd.as_raw_fd()).into_bytes();
    path.extend_from_slice(name_bytes);
    // 108: `sun_path`'s length on this platform.
    let mut addr = libc::sockaddr_un { sun_family: libc::AF_UNIX as libc::sa_family_t, sun_path: [0; 108] };
    if path.len() >= addr.sun_path.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "a socket's path past 107 bytes"));
    }
    for (d, s) in addr.sun_path.iter_mut().zip(path.iter()) {
        *d = *s as libc::c_char;
    }
    let len = (std::mem::size_of::<libc::sa_family_t>() + path.len() + 1) as libc::socklen_t;
    let r = {
        let _creds = GuestFsCreds::assume(uid, gid)?;
        let r = unsafe { libc::connect(sock.as_raw_fd(), &addr as *const libc::sockaddr_un as *const libc::sockaddr, len) };
        if r < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
        // the credentials are given back here
    };
    r?;
    Ok(sock)
}

/// The thread's filesystem uid now (an invalid id changes nothing and answers the current one).
pub fn fsuid_now() -> u32 {
    setfsuid(u32::MAX)
}

// ------------------------------------------------------------------ directories, never through a symlink

fn cname(name: &str) -> io::Result<CString> {
    if name.is_empty() || name.contains('/') || name == "." || name == ".." {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "a name in a directory"));
    }
    CString::new(name).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a name with a NUL byte"))
}

/// A directory opened for the `*at` calls, never through a symlink at its last component
/// (`O_NOFOLLOW` with `O_DIRECTORY`: a symlink there is `ELOOP` or `ENOTDIR`, never followed).
#[derive(Debug)]
pub struct Dir(OwnedFd);

impl Dir {
    /// The directory at `path`, whose components above the last are trusted (root's).
    pub fn open(path: &Path) -> io::Result<Dir> {
        let dir = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW).open(path)?;
        Ok(Dir(OwnedFd::from(dir)))
    }

    fn fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }

    /// `mkdirat` of a directory that must not be there yet (`EEXIST` otherwise), then opened
    /// without following a symlink, and its mode set exactly (the umask does not decide it).
    pub fn make_dir(&self, name: &str, mode: u32) -> io::Result<Dir> {
        let c = cname(name)?;
        ret(unsafe { libc::mkdirat(self.fd(), c.as_ptr(), mode as libc::mode_t) })?;
        let fd = unsafe { libc::openat(self.fd(), c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let d = Dir(unsafe { OwnedFd::from_raw_fd(fd) });
        d.chmod(mode)?;
        Ok(d)
    }

    /// `fchmod` of the directory itself.
    pub fn chmod(&self, mode: u32) -> io::Result<()> {
        fchmod(self.fd(), mode)
    }

    /// `fchown` of the directory itself: root's work, a no-op when not root (the unit tests).
    pub fn give_to(&self, uid: u32, gid: u32) -> io::Result<()> {
        if is_root() {
            fchown(self.fd(), uid, gid)?;
        }
        Ok(())
    }

    /// A hard link of `from` (a trusted path: the config's, or the guest's disk under root's
    /// directory) at `name` here; `EEXIST` if anything is there.
    pub fn hard_link(&self, from: &Path, name: &str) -> io::Result<()> {
        let src = cstr(from)?;
        let c = cname(name)?;
        ret(unsafe { libc::linkat(libc::AT_FDCWD, src.as_ptr(), self.fd(), c.as_ptr(), 0) })
    }

    /// Whether [`Self::hard_link`] of `from` at `name` here would hold, asked by making one and
    /// removing it at once. `Ok(true)`: the link holds, and a hard link does not cross a
    /// filesystem. `Ok(false)`: `link(2)` refused it with `EXDEV`, as it does across filesystems
    /// and across mounts (a bind mount of one filesystem too), between an overlay filesystem's
    /// own paths and a path beside it on its upper layer's filesystem, and between two overlays
    /// over one filesystem; a lower layer's file links into the overlay, which copies it up.
    /// `Err`: the link could not be tried, and the question stays open: this directory is not
    /// the caller's to write, the filesystem is read-only or full, `fs.protected_hardlinks` stops
    /// a caller who neither owns the file nor may write it. `name` is the caller's own probe name:
    /// what is already there is a probe an earlier check left (one killed between the link and its
    /// removal, whose pid this process now has), and is removed before the link is tried once more,
    /// so that a leftover does not turn every later check with that pid back to the device
    /// numbers. The link is the file itself: one that a failed removal leaves behind is harmless,
    /// and is said in the log.
    pub fn hard_link_holds(&self, from: &Path, name: &str) -> io::Result<bool> {
        let made = match self.hard_link(from, name) {
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
                self.remove(name)?;
                self.hard_link(from, name)
            }
            other => other,
        };
        match made {
            Ok(()) => {
                if let Err(e) = self.remove(name) {
                    tracing::warn!(error = %e, name, "a link tried by a check was not removed");
                }
                Ok(true)
            }
            Err(e) if e.raw_os_error() == Some(libc::EXDEV) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// `unlinkat` of `name` here, never of a directory.
    fn remove(&self, name: &str) -> io::Result<()> {
        let c = cname(name)?;
        ret(unsafe { libc::unlinkat(self.fd(), c.as_ptr(), 0) })
    }

    /// The mode and the owner of the entry `name`, opened `O_PATH | O_NOFOLLOW` and changed
    /// through `/proc/self/fd`, never through its name (refusing a symlink).
    pub fn set_entry(&self, name: &str, mode: u32, owner: Option<(u32, u32)>) -> io::Result<()> {
        let c = cname(name)?;
        let fd = unsafe { libc::openat(self.fd(), c.as_ptr(), libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let empty = b"\0";
        ret(unsafe { libc::fstatat(fd.as_raw_fd(), empty.as_ptr() as *const libc::c_char, &mut st, libc::AT_EMPTY_PATH) })?;
        if st.st_mode & libc::S_IFMT == libc::S_IFLNK {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{name}: a symlink")));
        }
        // fchmodat follows a symlink, but the descriptor's own entry in /proc/self/fd is the
        // inode it was opened on (checked above not to be a symlink).
        std::fs::set_permissions(format!("/proc/self/fd/{}", fd.as_raw_fd()), std::fs::Permissions::from_mode(mode))?;
        if let Some((uid, gid)) = owner {
            if is_root() {
                ret(unsafe { libc::fchownat(fd.as_raw_fd(), empty.as_ptr() as *const libc::c_char, uid, gid, libc::AT_EMPTY_PATH) })?;
            }
        }
        Ok(())
    }

    /// A new file at `name` (`O_CREAT | O_EXCL | O_NOFOLLOW`: nothing may be there), written whole.
    pub fn write_new(&self, name: &str, mode: u32, bytes: &[u8]) -> io::Result<()> {
        let c = cname(name)?;
        let fd = unsafe {
            libc::openat(self.fd(), c.as_ptr(), libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC, mode as libc::c_uint)
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut f = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        std::io::Write::write_all(&mut f, bytes)?;
        fchmod(f.as_raw_fd(), mode)
    }
}

/// For the tests of hard links across filesystems: an empty directory on another filesystem than
/// the temporary one's (`TMPDIR`), where `link(2)` says `EXDEV` for real: `/dev/shm`, or
/// `/tmp` when that is not (`TMPDIR` is in `/dev/shm`: scripts/tests_in_memory.sh), or
/// `/run/user/<uid>`, whichever is a directory on another filesystem than
/// `tempfile::tempdir()`'s, as the device numbers `stat(2)` reports say of two directories (on an
/// overlay filesystem a directory reports the overlay's own, never its layers'). `None`, after
/// saying why, where neither is: the refusal across filesystems cannot be had on such a host.
#[cfg(test)]
pub fn a_directory_on_another_filesystem() -> Option<tempfile::TempDir> {
    let here = tempfile::tempdir().unwrap();
    let dev = stat(here.path()).unwrap().dev;
    // SAFETY: getuid takes no arguments, touches no memory of ours and cannot fail.
    for base in ["/dev/shm".to_owned(), "/tmp".to_owned(), format!("/run/user/{}", unsafe { libc::getuid() })] {
        let Ok(other) = stat(Path::new(&base)) else { continue };
        if other.dev == dev || other.kind != Kind::Dir {
            continue;
        }
        if let Ok(dir) = tempfile::Builder::new().prefix(".hostside-test-").tempdir_in(&base) {
            return Some(dir);
        }
    }
    eprintln!("skipping: none of /dev/shm, /tmp and /run/user/<uid> is a directory on another filesystem than the temporary directory's (device number {dev}): a hard link across filesystems cannot be tried on this host");
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    /// The names in `dir`.
    fn names(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect()
    }

    #[test]
    fn a_hard_link_within_one_filesystem_holds_and_the_probe_leaves_nothing_behind() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("vmlinux");
        std::fs::write(&file, b"k").unwrap();
        // The state directory, and the directory a jail's root is (a level below it).
        let state = dir.path().join("state");
        std::fs::create_dir(&state).unwrap();
        let jail = state.join("jail");
        std::fs::create_dir(&jail).unwrap();
        assert!(Dir::open(&state).unwrap().hard_link_holds(&file, ".probe").unwrap());
        assert!(Dir::open(&jail).unwrap().hard_link_holds(&file, ".probe").unwrap());
        assert_eq!(names(&state), ["jail".to_string()], "the link is removed at once: only what the test made is there");
        assert_eq!(names(&jail), Vec::<String>::new());
        assert_eq!(std::fs::metadata(&file).unwrap().nlink(), 1, "and the file's link count is back");
        // Twice over: the name is free again after the first.
        assert!(Dir::open(&state).unwrap().hard_link_holds(&file, ".probe").unwrap());
        assert_eq!(names(&state), ["jail".to_string()]);
    }

    #[test]
    fn a_probe_an_earlier_check_left_is_removed_and_the_link_tried_again() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("vmlinux");
        std::fs::write(&file, b"k").unwrap();
        let state = dir.path().join("state");
        std::fs::create_dir(&state).unwrap();
        // What a check killed between its link and the removal leaves: the probe name, taken.
        std::fs::write(state.join(".probe"), b"left").unwrap();
        assert!(Dir::open(&state).unwrap().hard_link_holds(&file, ".probe").unwrap(), "a verdict, not EEXIST");
        assert_eq!(names(&state), Vec::<String>::new(), "the leftover is gone, and the new link too");
        // A directory at the name is not removed (unlinkat without AT_REMOVEDIR): no verdict.
        std::fs::create_dir(state.join(".probe")).unwrap();
        assert!(Dir::open(&state).unwrap().hard_link_holds(&file, ".probe").is_err());
        assert_eq!(names(&state), [".probe".to_string()]);
    }

    #[test]
    fn a_hard_link_across_filesystems_is_exdev_a_verdict_not_an_error() {
        let Some(other) = a_directory_on_another_filesystem() else { return };
        let here = tempfile::tempdir().unwrap();
        let file = here.path().join("vmlinux");
        std::fs::write(&file, b"k").unwrap();
        // The jail's direction: a file here, the state directory on the other filesystem.
        assert!(!Dir::open(other.path()).unwrap().hard_link_holds(&file, ".probe").unwrap(), "EXDEV");
        assert_eq!(names(other.path()), Vec::<String>::new(), "nothing was made there");
        // And the other way round.
        let file = other.path().join("vmlinux");
        std::fs::write(&file, b"k").unwrap();
        assert!(!Dir::open(here.path()).unwrap().hard_link_holds(&file, ".probe").unwrap(), "EXDEV");
        assert_eq!(names(here.path()), ["vmlinux".to_string()]);
    }

    #[test]
    fn a_hard_link_that_cannot_be_tried_is_no_verdict() {
        let dir = tempfile::tempdir().unwrap();
        let into = Dir::open(dir.path()).unwrap();
        // A file that is not there.
        let e = into.hard_link_holds(&dir.path().join("gone"), ".probe").unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ENOENT), "{e}");
        // A directory is never linked (EPERM): not a verdict of two filesystems.
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        let e = into.hard_link_holds(&sub, ".probe").unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::EPERM), "{e}");
        assert_eq!(names(dir.path()), ["sub".to_string()], "nothing was made");
        // (A name that is taken is a leftover probe, removed: a_probe_an_earlier_check_left_….)
        let file = dir.path().join("vmlinux");
        std::fs::write(&file, b"k").unwrap();
        // A directory the caller cannot write to: a verdict for root alone, who writes anywhere.
        if !is_root() {
            let locked = tempfile::tempdir().unwrap();
            std::fs::set_permissions(locked.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
            let e = Dir::open(locked.path()).unwrap().hard_link_holds(&file, ".probe").unwrap_err();
            std::fs::set_permissions(locked.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(e.raw_os_error(), Some(libc::EACCES), "{e}");
            assert_eq!(names(locked.path()), Vec::<String>::new());
        }
    }

    #[test]
    fn a_private_socket_is_0600_from_its_bind_and_listens() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api.sock");
        let listener = bind_unix_private(&path).unwrap();
        // Before any chmod: the mode the bind gave the file (a plain bind gives 0777 less the umask).
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        let _client = std::os::unix::net::UnixStream::connect(&path).unwrap();
        listener.set_nonblocking(false).unwrap();
        assert!(listener.accept().is_ok(), "it listens");
        assert!(bind_unix_private(&path).is_err(), "a path that is there is not bound over");
        assert!(bind_unix_private(&dir.path().join("x".repeat(120))).is_err(), "nor one too long");
    }
}
