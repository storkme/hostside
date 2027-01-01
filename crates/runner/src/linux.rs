//! What the runner asks of Linux alone: the cgroup of a process, a process's descriptor and
//! uid, a socket's peer, the filesystem credentials of one thread, and the end of a side
//! process's privileges. The rest of the runner reaches it as [`crate::os`].

use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::RawFd;
use std::path::Path;

use crate::os::{cstr, fchmod, is_root, ret, PeerCred};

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

/// One value (`avg60`, `total`) of the `some` line of a pressure file (the kernel's
/// Documentation/accounting/psi.rst). None when the line or the value is not there or does not read.
pub fn pressure_some<T: std::str::FromStr>(text: &str, key: &str) -> Option<T> {
    let line = text.lines().find_map(|l| l.strip_prefix("some "))?;
    line.split_whitespace().find_map(|w| w.strip_prefix(key)?.strip_prefix('='))?.parse().ok()
}

/// How much of the last minute the host's threads waited for a core, in percent, averaged by the
/// kernel over the cores in use: `some avg60` of `/proc/pressure/cpu`. None on a kernel without PSI.
pub fn cpu_wait_percent() -> Option<f64> {
    pressure_some(&std::fs::read_to_string("/proc/pressure/cpu").ok()?, "avg60")
}

/// The last capability the kernel knows (`/proc/sys/kernel/cap_last_cap`, 40 when it cannot be read).
fn cap_last_cap() -> libc::c_int {
    std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")
        .ok()
        .and_then(|t| t.trim().parse().ok())
        .unwrap_or(40)
}

/// Whether `/dev/kvm` is there and is a character device. Any error is false.
pub fn hypervisor_present() -> bool {
    use std::os::unix::fs::FileTypeExt;
    std::fs::metadata("/dev/kvm")
        .map(|m| m.file_type().is_char_device())
        .unwrap_or(false)
}

/// What holds a side process's memory, CPU and tasks: its cgroup.
#[derive(Clone)]
pub struct Bounds {
    /// `…/proxies/<id>/cgroup.procs`, as the child opens it.
    pub cgroup_procs: CString,
}

impl Bounds {
    pub fn command(&self, program: &Path) -> std::process::Command {
        std::process::Command::new(program)
    }

    /// # Safety
    ///
    /// Called from `ProxyDrop::apply`, in the forked child before its exec alone, where
    /// it neither allocates nor takes a lock; `self.cgroup_procs` is the
    /// runner's own cgroup file.
    pub unsafe fn enter(&self) -> io::Result<()> {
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
}

/// How a side process's privileges go on Linux: the bounding set, the groups, the gid, the uid and
/// the capabilities (root's work: the unit tests, which are not root, skip it), `no_new_privs`, and
/// the parent-death signal (after the uid changed: the kernel clears it on a change of credentials).
pub struct Privileges {
    cap_last_cap: libc::c_int,
}

impl Privileges {
    /// What the child needs, read in the parent.
    pub fn prepare() -> Privileges {
        Privileges { cap_last_cap: cap_last_cap() }
    }

    /// # Safety
    ///
    /// Called in a forked child before its exec alone: system calls and nothing else.
    pub unsafe fn drop_to(&self, uid: u32, gid: u32) -> io::Result<()> {
        // Before the uid and the capabilities go: a write with CAP_SYS_RESOURCE also sets the
        // floor the process may lower itself to later.
        write_oom_score_adj(OOM_SCORE_ADJ, CHILD_OOM_SCORE_ADJ)?;
        if libc::geteuid() == 0 {
            self.lower(uid, gid)?;
        }
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// # Safety
    ///
    /// Called from `drop_to`, in the forked child before its exec alone, where
    /// it neither allocates nor takes a lock. It lowers the child to the
    /// guest's uid and gid; anywhere else it costs the runner its privilege.
    unsafe fn lower(&self, uid: u32, gid: u32) -> io::Result<()> {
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
        if libc::setgid(gid) < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::setuid(uid) < 0 {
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

/// What every child of the runner writes to its `oom_score_adj` before its exec: 0. The unit
/// sets the runner itself below 0 (`OOMScoreAdjust`), and a child inherits that: the guests,
/// their sides and the helpers go back to 0, so that an OOM killer takes them before the runner.
pub const CHILD_OOM_SCORE_ADJ: &[u8] = b"0\n";
/// What the Firecracker of a guest booted with `killed_first` writes instead: 1000, the most
/// there is, so the host's OOM killer takes it before any process at 0. Among several at 1000
/// the kernel's order by size holds: its score is the process's memory plus the whole of the
/// host's at this value, the same addition for each.
pub const KILLED_FIRST_OOM_SCORE_ADJ: &[u8] = b"1000\n";
/// The file a process's own `oom_score_adj` is.
pub const OOM_SCORE_ADJ: &std::ffi::CStr = c"/proc/self/oom_score_adj";

/// Writes `value` to `file`, this process's `oom_score_adj` ([`OOM_SCORE_ADJ`]; a test names
/// another). Raising it needs no privilege. `EACCES` comes only for a value below the process's
/// `oom_score_adj_min`, so the inherited value is above `value` already: that is left as it
/// is. Any other failure is an error, so no child runs at the runner's own value unnoticed.
///
/// # Safety
///
/// Called in a forked child before its exec alone: open, write and close, nothing that
/// allocates or takes a lock.
pub unsafe fn write_oom_score_adj(file: &std::ffi::CStr, value: &[u8]) -> io::Result<()> {
    let fd = libc::open(file.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let n = libc::write(fd, value.as_ptr() as *const libc::c_void, value.len());
    let err = if n < 0 { Some(io::Error::last_os_error()) } else { None };
    libc::close(fd);
    match err {
        Some(e) if e.raw_os_error() == Some(libc::EACCES) => Ok(()),
        Some(e) => Err(e),
        None if n as usize != value.len() => Err(io::Error::from_raw_os_error(libc::EIO)),
        None => Ok(()),
    }
}

/// What a forked child does before it execs the jailer: its `oom_score_adj`, the parent-death
/// signal (SIGKILL), which holds only until the jailer's own `setuid` clears
/// it (a jailer that hangs before that still ends with its runner), and the
/// same check that the parent is still there. Guests are ended by their
/// cgroup: the unit's end (`KillMode=mixed`, once the runner has exited), or the next runner's start.
pub struct JailerDrop {
    pub parent_pid: libc::pid_t,
    /// The guest is booted with `killed_first`: 1000 rather than 0. None: 0, as every child.
    pub killed_first: Option<KilledFirst>,
}

/// How a `killed_first` child writes its `oom_score_adj`, and says when it could not.
pub struct KilledFirst {
    /// The file it writes 1000 to: [`OOM_SCORE_ADJ`] (a test names one that is not there).
    pub file: &'static std::ffi::CStr,
    /// The write end of a close-on-exec socket: one byte goes there when the write failed, and
    /// the parent reads it once the spawn has returned (the exec came after the byte).
    pub missed: std::os::fd::RawFd,
}

impl JailerDrop {
    /// # Safety
    ///
    /// Called in a forked child before its exec (`pre_exec`) alone: `prctl`, `getppid`, the
    /// write of `oom_score_adj`, and a write of one byte from a static to a descriptor the
    /// parent holds open until the spawn returns. Nothing allocates or takes a lock.
    pub unsafe fn apply(&self) -> io::Result<()> {
        // Firecracker keeps it through the jailer's exec and its setuid.
        match &self.killed_first {
            None => write_oom_score_adj(OOM_SCORE_ADJ, CHILD_OOM_SCORE_ADJ)?,
            Some(first) => {
                // A failed 1000 does not fail the boot: the guest runs at 0, as every other,
                // and the parent logs it.
                if write_oom_score_adj(first.file, KILLED_FIRST_OOM_SCORE_ADJ).is_err() {
                    write_oom_score_adj(OOM_SCORE_ADJ, CHILD_OOM_SCORE_ADJ)?;
                    let byte = b"!";
                    let _ = libc::write(first.missed, byte.as_ptr() as *const libc::c_void, 1);
                }
            }
        }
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
pub struct Pidfd(OwnedFd, u32);

impl Pidfd {
    pub fn open(pid: u32) -> io::Result<Pidfd> {
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0 as libc::c_uint) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` was just returned by pidfd_open, is open, and nothing else owns it.
        Ok(Pidfd(unsafe { OwnedFd::from_raw_fd(fd as RawFd) }, pid))
    }

    /// The pid it was opened for.
    pub fn pid(&self) -> u32 {
        self.1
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

    /// `SIGHUP`, through the descriptor: to the process it was opened for or to nobody.
    pub fn hangup(&self) -> io::Result<()> {
        self.signal(libc::SIGHUP)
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

// ------------------------------------------------------------------ an entry of a directory

/// The mode and the owner of the entry `name` of `dir`, opened `O_PATH | O_NOFOLLOW` and changed
/// through `/proc/self/fd`, never through its name (refusing a symlink).
pub fn set_entry(dir: RawFd, name: &CStr, mode: u32, owner: Option<(u32, u32)>) -> io::Result<()> {
    // SAFETY: `name` is a C string that outlives the call; a wrong `dir` is EBADF.
    let fd = unsafe { libc::openat(dir, name.as_ptr(), libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let empty = b"\0";
    ret(unsafe { libc::fstatat(fd.as_raw_fd(), empty.as_ptr() as *const libc::c_char, &mut st, libc::AT_EMPTY_PATH) })?;
    if st.st_mode & libc::S_IFMT == libc::S_IFLNK {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{}: a symlink", name.to_string_lossy())));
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
