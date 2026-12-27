//! What the runner asks of macOS: [`crate::linux`]'s names and promises by what a Mac has, reached
//! as [`crate::os`]. Where it promises less, it says so.

use std::ffi::{c_int, c_void, CString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;

use crate::os::{cstr, is_root, ret, PeerCred};

// SAFETY: the two are declared as <pthread/pthread_spis.h> and <sys/unistd.h> have them; they take numbers alone.
unsafe extern "C" {
    /// The calling thread's directory alone; -1 gives it the process's again.
    fn pthread_fchdir_np(fd: c_int) -> c_int;
    /// The calling thread's credentials alone (its groups become the gid's); the two NONE values undo it.
    fn pthread_setugid_np(uid: libc::uid_t, gid: libc::gid_t) -> c_int;
}
const NONE: u32 = u32::MAX - 100; // KAUTH_UID_NONE, KAUTH_GID_NONE

fn sysctl_u64(name: &std::ffi::CStr) -> Option<u64> {
    let (mut v, mut len) = (0u64, size_of::<u64>());
    // SAFETY: `v` and its length are this frame's; a shorter value fills the low bytes (little-endian).
    let r = unsafe { libc::sysctlbyname(name.as_ptr(), (&raw mut v).cast(), &mut len, std::ptr::null_mut(), 0) };
    (r == 0).then_some(v)
}

/// What could be had without swapping: free, inactive and purgeable pages. macOS has no MemAvailable.
pub fn mem_available() -> Option<u64> {
    let mut vm: libc::vm_statistics64 = unsafe { std::mem::zeroed() };
    let mut n = (size_of::<libc::vm_statistics64>() / size_of::<c_int>()) as libc::mach_msg_type_number_t;
    // SAFETY: `vm` holds `n` ints.
    #[allow(deprecated)]
    let r = unsafe { libc::host_statistics64(libc::mach_host_self(), libc::HOST_VM_INFO64, (&raw mut vm).cast(), &mut n) };
    let page = sysctl_u64(c"hw.pagesize")?;
    (r == 0).then(|| (u64::from(vm.free_count) + u64::from(vm.inactive_count) + u64::from(vm.purgeable_count)) * page)
}

/// macOS keeps no pressure figure: not known.
pub fn cpu_wait_percent() -> Option<f64> {
    None
}

/// The versions of macOS that the Seatbelt profiles were tried on: they name system calls by number, as
/// one version's libraries make them.
const TRIED_ON: &[&str] = &["27.3"];

/// A few words where this Mac's version is none of [`TRIED_ON`], for whoever reads that a boot failed.
pub fn untried() -> Option<String> {
    let (mut v, mut len) = ([0u8; 32], 32usize);
    // SAFETY: `v` and its length are this frame's.
    let r = unsafe { libc::sysctlbyname(c"kern.osproductversion".as_ptr(), v.as_mut_ptr().cast(), &mut len, std::ptr::null_mut(), 0) };
    let version = if r == 0 { String::from_utf8_lossy(&v[..len.min(32)]).trim_end_matches('\0').to_string() } else { "of unknown version".into() };
    untried_of(&version)
}

fn untried_of(version: &str) -> Option<String> {
    let tried = |t: &&str| version.strip_prefix(*t).is_some_and(|rest| rest.is_empty() || rest.starts_with('.'));
    (!TRIED_ON.iter().any(tried)).then(|| format!("this is macOS {version}, and this release was tried on {} alone: a guest may not start here, or may end", TRIED_ON.join(", ")))
}

/// Whether this Mac runs guests (Hypervisor.framework).
pub fn hypervisor_present() -> bool {
    sysctl_u64(c"kern.hv_support") == Some(1)
}

pub(crate) fn bsdinfo(pid: u32) -> io::Result<libc::proc_bsdinfo> {
    // SAFETY: all zeroes is a `proc_bsdinfo`.
    let mut i: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let len = size_of::<libc::proc_bsdinfo>() as c_int;
    // SAFETY: `i` is `len` bytes.
    let n = unsafe { libc::proc_pidinfo(pid as c_int, libc::PROC_PIDTBSDINFO, 0, (&raw mut i).cast(), len) };
    if n == len {
        Ok(i)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// `proc_regioninfo` of <sys/proc_info.h>, which this version of the libc crate lacks.
#[repr(C)]
struct RegionInfo {
    head: [u32; 4],
    offset: u64,
    behaviour: [u32; 3],
    pages_resident: u32,
    pages_shared_now_private: u32,
    pages_swapped_out: u32,
    rest: [u32; 8],
    address: u64,
    size: u64,
}

/// The most regions a process's memory is added up over. A VMM was seen with under 400.
const REGIONS_MAX: usize = 20_000;

/// How many bytes of memory `pid` holds, resident or compressed, each page once. `most` spares the
/// look at every region: the system's own figure is asked first, and is the answer where it is no
/// more. That figure counts a page of a guest's twice once a device has touched it too, so it is
/// never too low, and past `most` it says nothing.
pub fn memory_of(pid: u32, most: u64) -> io::Result<u64> {
    // SAFETY: all zeroes is a `rusage_info_v4`.
    let mut r: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
    // SAFETY: `r` is of the flavour asked for.
    ret(unsafe { libc::proc_pid_rusage(pid as c_int, libc::RUSAGE_INFO_V4, (&raw mut r).cast()) })?;
    let quick = r.ri_phys_footprint.max(r.ri_resident_size);
    if quick <= most {
        return Ok(quick);
    }
    const PROC_PIDREGIONINFO: c_int = 7; // <sys/proc_info.h>
    let len = size_of::<RegionInfo>() as c_int;
    let (mut at, mut pages) = (0u64, 0u64);
    for _ in 0..REGIONS_MAX {
        // SAFETY: all zeroes is a `proc_regioninfo`.
        let mut i: RegionInfo = unsafe { std::mem::zeroed() };
        // SAFETY: `i` is `len` bytes. It answers the first region at or after `at`.
        if unsafe { libc::proc_pidinfo(pid as c_int, PROC_PIDREGIONINFO, at, (&raw mut i).cast(), len) } != len {
            let e = io::Error::last_os_error();
            // No region is left; or no process.
            return if e.raw_os_error() == Some(libc::EINVAL) { Ok(pages * sysctl_u64(c"hw.pagesize").unwrap_or(16384)) } else { Err(e) };
        }
        pages += u64::from(i.pages_resident) + u64::from(i.pages_swapped_out);
        at = i.address + i.size;
    }
    Err(io::Error::other(format!("its memory is in more than {REGIONS_MAX} regions")))
}

pub fn proc_uid(pid: u32) -> io::Result<u32> {
    bsdinfo(pid).map(|i| i.pbi_uid)
}

/// Every process; an error is an error, never "none".
pub fn all_pids() -> io::Result<Vec<u32>> {
    // SAFETY: with no buffer it answers how many there are.
    let n = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    if n <= 0 {
        return Err(io::Error::last_os_error());
    }
    let mut v = vec![0 as libc::pid_t; n as usize + 256];
    let size = (v.len() * size_of::<libc::pid_t>()) as c_int;
    // SAFETY: `v` is `size` bytes.
    let n = unsafe { libc::proc_listallpids(v.as_mut_ptr().cast(), size) };
    if n <= 0 || n as usize >= v.len() {
        return Err(io::Error::other("the processes could not be listed whole"));
    }
    v.truncate(n as usize);
    Ok(v.into_iter().map(|p| p as u32).collect())
}

/// What holds a side process's memory: a hard limit, past which the kernel kills it. Its CPU and
/// threads are [`crate::helper`]'s to watch.
#[derive(Clone)]
pub struct Bounds {
    pub mem_mib: u32,
}

impl Bounds {
    /// `taskpolicy` becomes the program: the same pid, the same descriptors.
    pub fn command(&self, program: &Path) -> std::process::Command {
        let mut cmd = std::process::Command::new("/usr/sbin/taskpolicy");
        cmd.arg("-m").arg(self.mem_mib.to_string()).arg(program);
        cmd
    }

    /// # Safety
    ///
    /// None is asked: on Linux it is the child's step into its cgroup.
    pub unsafe fn enter(&self) -> io::Result<()> {
        Ok(())
    }
}

/// How a side process's privileges go on a Mac: the groups, the gid and the uid (root's work: the
/// unit tests, which are not root, skip it). There are no capabilities and no `no_new_privs`, and
/// no parent-death signal either: a side ends itself when its stdin does, which the runner holds.
pub struct Privileges;

impl Privileges {
    pub fn prepare() -> Privileges {
        Privileges
    }

    /// # Safety
    ///
    /// Called in a forked child before its exec alone: system calls and nothing else.
    pub unsafe fn drop_to(&self, uid: u32, gid: u32) -> io::Result<()> {
        if libc::geteuid() == 0 && (libc::setgroups(0, std::ptr::null()) < 0 || libc::setgid(gid) < 0 || libc::setuid(uid) < 0) {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// The thread's effective uid now.
pub fn fsuid_now() -> u32 {
    crate::os::euid()
}

fn unix_addr(bytes: &[u8]) -> io::Result<libc::sockaddr_un> {
    // SAFETY: all zeroes is a `sockaddr_un`.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    if bytes.is_empty() || bytes.len() >= addr.sun_path.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "a socket path of 1 to 103 bytes"));
    }
    addr.sun_path.iter_mut().zip(bytes).for_each(|(to, from)| *to = *from as libc::c_char);
    Ok(addr)
}

fn unix_socket() -> io::Result<OwnedFd> {
    // SAFETY: a new descriptor, owned at once.
    let s = unsafe {
        let fd = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        OwnedFd::from_raw_fd(fd)
    };
    if unsafe { libc::fcntl(s.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 || unsafe { libc::fcntl(s.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(s)
}

const ADDR_LEN: libc::socklen_t = size_of::<libc::sockaddr_un>() as libc::socklen_t;

/// The mode is set between the bind and the listen: nobody can connect before the listen.
pub fn bind_unix_private(path: &Path) -> io::Result<std::os::unix::net::UnixListener> {
    let addr = unix_addr(path.as_os_str().as_encoded_bytes())?;
    let name = cstr(path)?;
    let sock = unix_socket()?;
    // SAFETY: `addr` is a whole sockaddr_un, `name` a C string.
    unsafe {
        ret(libc::bind(sock.as_raw_fd(), (&raw const addr).cast(), ADDR_LEN))?;
        let rest = ret(libc::fchmodat(libc::AT_FDCWD, name.as_ptr(), 0o600, libc::AT_SYMLINK_NOFOLLOW)).and_then(|()| ret(libc::listen(sock.as_raw_fd(), 128)));
        if let Err(e) = rest {
            let _ = std::fs::remove_file(path);
            return Err(e);
        }
    }
    Ok(sock.into())
}

/// A child, by its pid and the moment it started. There is no pidfd: between the look and the
/// signal the pid could change hands, in theory; macOS gives pids out in turn, so a pid comes
/// back only after some 99,000 others.
#[derive(Debug)]
pub struct Pidfd {
    pid: u32,
    pub(crate) started: (u64, u64),
}

impl Pidfd {
    pub fn open(pid: u32) -> io::Result<Pidfd> {
        // A child that has ended already has nothing to signal, and is no error: its wait says so.
        let started = match bsdinfo(pid) {
            Ok(i) => (i.pbi_start_tvsec, i.pbi_start_tvusec),
            Err(e) if e.raw_os_error() == Some(libc::ESRCH) => (0, 0),
            Err(e) => return Err(e),
        };
        Ok(Pidfd { pid, started })
    }
    pub fn kill(&self) -> io::Result<()> {
        if !self.unreaped() {
            return Err(io::Error::from_raw_os_error(libc::ESRCH));
        }
        // SAFETY: two numbers; the process was just seen to be the one that was opened.
        ret(unsafe { libc::kill(self.pid as libc::pid_t, libc::SIGKILL) })
    }
    /// `SIGHUP`, once the pid is seen to be the process that was opened (its start time). The
    /// window left is the instant between that look and the `kill`.
    pub fn hangup(&self) -> io::Result<()> {
        if !self.unreaped() {
            return Err(io::Error::from_raw_os_error(libc::ESRCH));
        }
        // SAFETY: two numbers; the process was just seen to be the one that was opened.
        ret(unsafe { libc::kill(self.pid as libc::pid_t, libc::SIGHUP) })
    }
    /// Here a zombie does not count: it answers nobody.
    pub fn unreaped(&self) -> bool {
        bsdinfo(self.pid).is_ok_and(|i| (i.pbi_start_tvsec, i.pbi_start_tvusec) == self.started)
    }
}

pub fn peer_cred(fd: RawFd) -> io::Result<PeerCred> {
    // SAFETY: all zeroes is an `xucred`.
    let mut c: libc::xucred = unsafe { std::mem::zeroed() };
    let mut len = size_of::<libc::xucred>() as libc::socklen_t;
    let mut pid: libc::pid_t = 0;
    let mut plen = size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: each value and its length are this frame's.
    unsafe {
        ret(libc::getsockopt(fd, libc::SOL_LOCAL, libc::LOCAL_PEERCRED, (&raw mut c).cast::<c_void>(), &mut len))?;
        ret(libc::getsockopt(fd, libc::SOL_LOCAL, libc::LOCAL_PEERPID, (&raw mut pid).cast::<c_void>(), &mut plen))?;
    }
    if c.cr_version != libc::XUCRED_VERSION || c.cr_ngroups < 1 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "no peer credentials"));
    }
    Ok(PeerCred { pid, uid: c.cr_uid, gid: c.cr_groups[0] })
}

/// `connect_unix_as` for a Mac: this thread stands in the directory (opened as root) and has the
/// guest's credentials while it connects to the bare name, then neither.
pub fn connect_unix_as(dir: &Path, name: &std::ffi::OsStr, uid: u32, gid: u32) -> io::Result<OwnedFd> {
    let name = name.as_encoded_bytes();
    if name.is_empty() || name.contains(&b'/') || name == b"." || name == b".." {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "a socket's name in its directory"));
    }
    struct Here;
    impl Drop for Here {
        fn drop(&mut self) {
            // SAFETY: a number: this thread has the process's directory again.
            if unsafe { pthread_fchdir_np(-1) } != 0 {
                std::process::abort();
            }
        }
    }
    struct As(bool);
    impl Drop for As {
        fn drop(&mut self) {
            // SAFETY: two numbers: this thread has the process's credentials again.
            if self.0 && unsafe { pthread_setugid_np(NONE, NONE) } != 0 {
                // A thread that stayed the guest's must do nothing more.
                std::process::abort();
            }
        }
    }
    let addr = unix_addr(name)?;
    let cdir: CString = cstr(dir)?;
    // SAFETY: `cdir` is a C string that outlives the call.
    let dfd = unsafe { libc::open(cdir.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if dfd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `dfd` was just opened and checked, and nobody else has it.
    let dfd = unsafe { OwnedFd::from_raw_fd(dfd) };
    let sock = unix_socket()?;
    // SAFETY: an open descriptor; this thread alone is moved.
    ret(unsafe { pthread_fchdir_np(dfd.as_raw_fd()) })?;
    let _here = Here;
    let mut creds = As(false);
    if is_root() {
        // SAFETY: two numbers; this thread's credentials alone change.
        ret(unsafe { pthread_setugid_np(uid, gid) })?;
        creds.0 = true;
        if crate::os::euid() != uid {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "the thread did not become the guest's"));
        }
    } else if crate::os::euid() != uid {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "only root can walk as another uid"));
    }
    // SAFETY: `addr` is a whole sockaddr_un that outlives the call.
    ret(unsafe { libc::connect(sock.as_raw_fd(), (&raw const addr).cast(), ADDR_LEN) })?;
    drop(creds);
    Ok(sock)
}

/// The mode and owner of the entry `name` of `dir`, by name and never through a symlink.
pub fn set_entry(dir: RawFd, name: &std::ffi::CStr, mode: u32, owner: Option<(u32, u32)>) -> io::Result<()> {
    // SAFETY: all zeroes is a `stat`.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: a C string and this frame's `st`.
    unsafe {
        ret(libc::fstatat(dir, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW))?;
        if st.st_mode & libc::S_IFMT == libc::S_IFLNK {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{}: a symlink", name.to_string_lossy())));
        }
        ret(libc::fchmodat(dir, name.as_ptr(), mode as libc::mode_t, libc::AT_SYMLINK_NOFOLLOW))?;
        if let Some((uid, gid)) = owner.filter(|_| is_root()) {
            ret(libc::fchownat(dir, name.as_ptr(), uid, gid, libc::AT_SYMLINK_NOFOLLOW))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_version_nobody_tried_is_said() {
        for (version, untried) in [("27.3", false), ("27.3.1", false), ("27.30", true), ("27.4", true), ("28.0", true), ("", true)] {
            assert_eq!(super::untried_of(version).is_some(), untried, "{version}");
        }
    }
}
