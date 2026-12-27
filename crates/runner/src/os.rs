//! What the runner asks of the system it runs on and std does not wrap: ownership and modes, a
//! filesystem's free space, a user's uid, and the drop to a side process's uid in a forked child
//! before its exec (where nothing may allocate or take a lock: everything the child needs is
//! prepared here, in the parent, as plain bytes). What is the same on every Unix is here; what
//! differs is in [`crate::linux`] and [`crate::macos`], under the same names, and is reached
//! through this module.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::RawFd;
use std::path::Path;

#[cfg(target_os = "linux")]
use crate::linux as system;
#[cfg(target_os = "macos")]
use crate::macos as system;

pub use system::{bind_unix_private, connect_unix_as, cpu_wait_percent, fsuid_now, hypervisor_present, mem_available, peer_cred, proc_uid, Bounds, Pidfd, Privileges};

pub fn cstr(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a path with a NUL byte"))
}

pub(crate) fn ret(r: libc::c_int) -> io::Result<()> {
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The file or directory at `path` on the drive when this returns: `fsync(2)`, and on a Mac
/// `F_FULLFSYNC` (std's `sync_all`), without which the bytes may still be in the drive's cache.
pub fn sync_path(path: &Path) -> io::Result<()> {
    off_the_async_thread();
    std::fs::File::open(path)?.sync_all()
}

/// A guest's disk on the drive, and what it is found by: its entry in the guest's directory
/// and that directory's in `vms`, both new since the create.
pub fn sync_disk(disk: &Path) -> io::Result<()> {
    sync_path(disk)?;
    disk.ancestors().skip(1).take(2).try_for_each(sync_path)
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
    // SAFETY: a number and two ids: a descriptor that is not open is EBADF.
    ret(unsafe { libc::fchown(fd, uid, gid) })
}

/// `fchmod(2)` on an open descriptor.
pub fn fchmod(fd: RawFd, mode: u32) -> io::Result<()> {
    // SAFETY: as `fchown`: a wrong descriptor is an error, nothing else.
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
    off_the_async_thread();
    let c = cstr(path)?;
    // SAFETY: all zeroes is a `stat`; `c` is a C string, and both outlive the calls that fill `st`.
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
        #[allow(clippy::unnecessary_cast)] // u16 on a Mac
        mode: st.st_mode as u32 & 0o7777,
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
    // SAFETY: all zeroes is a `statfs`; `c` is a C string, and both outlive the call that fills `st`.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    ret(unsafe { libc::statfs(c.as_ptr(), &mut st) })?;
    Ok(st.f_blocks as u64 * st.f_bsize as u64)
}

/// The bytes a unprivileged user can still write on `path`'s filesystem (`f_bavail`).
/// This module's calls on the file system come here first. A test marks the thread its runtime
/// polls on (`ASYNC_THREAD`), and a call made there panics. Nothing outside tests.
pub(crate) fn off_the_async_thread() {
    #[cfg(test)]
    assert!(!ASYNC_THREAD.with(std::cell::Cell::get), "a file system call on the async thread");
}

#[cfg(test)]
thread_local! {
    pub(crate) static ASYNC_THREAD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub fn statfs_available(path: &Path) -> io::Result<u64> {
    off_the_async_thread();
    let c = cstr(path)?;
    // SAFETY: all zeroes is a `statfs`; `c` is a C string, and both outlive the call that fills `st`.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    ret(unsafe { libc::statfs(c.as_ptr(), &mut st) })?;
    Ok(st.f_bavail as u64 * st.f_bsize as u64)
}

pub fn is_root() -> bool {
    euid() == 0
}

/// The effective uid of this process.
pub fn euid() -> u32 {
    // SAFETY: `geteuid` takes no argument, touches no memory and cannot fail.
    unsafe { libc::geteuid() }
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
    // SAFETY: `cur` is this frame's, and the call fills it.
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
    /// What holds its memory, and on Linux its CPU and tasks.
    pub bounds: Bounds,
    /// The runner's pid: the child checks the parent is still this.
    pub parent_pid: libc::pid_t,
    /// How this system takes a process's privileges away.
    pub privileges: Privileges,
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
    /// nor takes a lock; `fd3` must be valid there.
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
        // While still root: a cgroup's files are root's.
        self.bounds.enter()?;
        self.privileges.drop_to(self.uid, self.gid)?;
        if libc::getppid() != self.parent_pid {
            // The parent died before the signal was armed: never run unwatched.
            libc::_exit(127);
        }
        Ok(())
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
        // SAFETY: `c` is a C string that outlives the call; the descriptor is this `Dir`'s own.
        ret(unsafe { libc::mkdirat(self.fd(), c.as_ptr(), mode as libc::mode_t) })?;
        // SAFETY: as `mkdirat` above.
        let fd = unsafe { libc::openat(self.fd(), c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` was just opened and checked, and nobody else has it.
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
        // SAFETY: both names are C strings that outlive the call; the descriptor is this `Dir`'s own.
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
        // SAFETY: `c` is a C string that outlives the call; the descriptor is this `Dir`'s own.
        ret(unsafe { libc::unlinkat(self.fd(), c.as_ptr(), 0) })
    }

    /// The mode and the owner of the entry `name`, never through a symlink.
    pub fn set_entry(&self, name: &str, mode: u32, owner: Option<(u32, u32)>) -> io::Result<()> {
        system::set_entry(self.fd(), &cname(name)?, mode, owner)
    }

    /// A new file at `name` (`O_CREAT | O_EXCL | O_NOFOLLOW`: nothing may be there), written whole.
    pub fn write_new(&self, name: &str, mode: u32, bytes: &[u8]) -> io::Result<()> {
        let c = cname(name)?;
        // SAFETY: `c` is a C string that outlives the call; the descriptor is this `Dir`'s own.
        let fd = unsafe {
            libc::openat(self.fd(), c.as_ptr(), libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC, mode as libc::c_uint)
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` was just opened and checked, and nobody else has it.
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
