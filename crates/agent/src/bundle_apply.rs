//! The boot step that moves a staged bundle import into place (proposal 0018, §3).
//!
//! Runs as PID 1 after `/work` is mounted and `.sb` and its directories are made,
//! and before the root overlay is mounted. Every path is reached through directory
//! descriptors without following links, and every step is safe to cut by a power
//! loss and run again on the next boot.

use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};

use rustix::fs::{fstat, openat, seek, statat, AtFlags, FileType, Mode, OFlags, RawDir, SeekFrom};
use rustix::io::Errno;

/// Cap on `.sb/import/.applied` (matches the manifest's 1 MiB cap; a real marker
/// holds only the sandbox name and export timestamp).
const MAX_MARKER_BYTES: usize = 1024 * 1024;

/// Maximum ancestor directory descriptors kept open while walking a deep tree for
/// removal. Older ancestors are closed and reopened via `..` when ascending, so
/// arbitrarily deep trees never exhaust `RLIMIT_NOFILE` or the call stack.
const MAX_OPEN_DIRS: usize = 32;

/// How many names of a directory being removed are listed at a time.
const REMOVE_BATCH: usize = 256;

/// How many entries of `import/work` are listed at a time.
const MOVE_BATCH: usize = 1024;

/// Outcome of the boot import step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applied {
    /// No `.sb/import` was present.
    Nothing,
    /// An unmarked `.sb/import` was present and removed.
    Removed,
    /// A marked `.sb/import` was moved into place and `.sb/imported` was written.
    Done,
}

/// Apply a staged bundle import under `sb` (`/work/.sb`) into `work` (`/work`).
///
/// With no `.sb/import`, this performs one failed `openat` (`ENOENT`) and nothing else.
pub fn apply(sb: &OwnedFd, work: &OwnedFd) -> io::Result<Applied> {
    apply_with(sb.as_fd(), work.as_fd(), &mut RealOps)
}

/// Every mutating filesystem operation performed by [`apply`], routed through one
/// trait so tests can fail any n-th operation and verify crash recovery.
trait Ops {
    fn unlinkat(&mut self, dir: BorrowedFd<'_>, name: &CStr, flags: AtFlags) -> io::Result<()>;
    fn renameat(
        &mut self,
        old_dir: BorrowedFd<'_>,
        old_name: &CStr,
        new_dir: BorrowedFd<'_>,
        new_name: &CStr,
    ) -> io::Result<()>;
    fn fchmod(&mut self, fd: BorrowedFd<'_>, mode: Mode) -> io::Result<()>;
    fn chmodat_nofollow(&mut self, dir: BorrowedFd<'_>, name: &CStr, mode: Mode) -> io::Result<()>;
    fn create_file_excl(&mut self, dir: BorrowedFd<'_>, name: &CStr, mode: Mode) -> io::Result<OwnedFd>;
    fn write_all(&mut self, fd: BorrowedFd<'_>, data: &[u8]) -> io::Result<()>;
    fn fsync(&mut self, fd: BorrowedFd<'_>) -> io::Result<()>;
    fn syncfs(&mut self, fd: BorrowedFd<'_>) -> io::Result<()>;
}

struct RealOps;

impl Ops for RealOps {
    fn unlinkat(&mut self, dir: BorrowedFd<'_>, name: &CStr, flags: AtFlags) -> io::Result<()> {
        rustix::fs::unlinkat(dir, name, flags).map_err(Into::into)
    }

    fn renameat(
        &mut self,
        old_dir: BorrowedFd<'_>,
        old_name: &CStr,
        new_dir: BorrowedFd<'_>,
        new_name: &CStr,
    ) -> io::Result<()> {
        rustix::fs::renameat(old_dir, old_name, new_dir, new_name).map_err(Into::into)
    }

    fn fchmod(&mut self, fd: BorrowedFd<'_>, mode: Mode) -> io::Result<()> {
        rustix::fs::fchmod(fd, mode).map_err(Into::into)
    }

    fn chmodat_nofollow(&mut self, dir: BorrowedFd<'_>, name: &CStr, mode: Mode) -> io::Result<()> {
        // Linux 6.6+ unified syscall number across architectures; missing from musl aarch64 libc.
        const SYS_FCHMODAT2: libc::c_long = 452;
        // SAFETY: `dir` is an open directory fd and `name` is a NUL-terminated C string.
        let rc = unsafe {
            libc::syscall(
                SYS_FCHMODAT2,
                dir.as_raw_fd(),
                name.as_ptr(),
                mode.as_raw_mode() as libc::c_uint,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOSYS) {
            // Older kernel: caller already verified via AT_SYMLINK_NOFOLLOW that `name` is a dir.
            return rustix::fs::chmodat(dir, name, mode, AtFlags::empty()).map_err(Into::into);
        }
        Err(err)
    }

    fn create_file_excl(&mut self, dir: BorrowedFd<'_>, name: &CStr, mode: Mode) -> io::Result<OwnedFd> {
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        openat(dir, name, flags, mode).map_err(Into::into)
    }

    fn write_all(&mut self, fd: BorrowedFd<'_>, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            match rustix::io::write(fd, data) {
                Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "short write")),
                Ok(n) => data = &data[n..],
                Err(Errno::INTR) => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    fn fsync(&mut self, fd: BorrowedFd<'_>) -> io::Result<()> {
        rustix::fs::fsync(fd).map_err(Into::into)
    }

    fn syncfs(&mut self, fd: BorrowedFd<'_>) -> io::Result<()> {
        rustix::fs::syncfs(fd).map_err(Into::into)
    }
}

fn apply_with<O: Ops>(sb: BorrowedFd<'_>, work: BorrowedFd<'_>, ops: &mut O) -> io::Result<Applied> {
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    // Fast path: with no `.sb/import`, one failed openat and nothing else.
    let import = match openat(sb, c"import", dir_flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(Applied::Nothing),
        Err(e) => return Err(io_err("opening .sb/import", e)),
    };

    let sb_dev = fstat(sb).map_err(|e| io_err("stating .sb", e))?.st_dev;
    if fstat(work).map_err(|e| io_err("stating /work", e))?.st_dev != sb_dev {
        return Err(cross_dev("/work"));
    }
    if fstat(&import).map_err(|e| io_err("stating .sb/import", e))?.st_dev != sb_dev {
        return Err(cross_dev(".sb/import"));
    }

    // Row 1: `import/` and no marker -> `import/` is removed.
    let marker_flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let marker_fd = match openat(&import, c".applied", marker_flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => {
            empty_dir(ops, import.as_fd(), true)?;
            drop(import);
            ops.unlinkat(sb, c"import", AtFlags::REMOVEDIR)
                .map_err(|e| ctx("removing .sb/import", e))?;
            return Ok(Applied::Removed);
        }
        Err(e) => return Err(io_err("opening .sb/import/.applied", e)),
    };
    let marker_st = fstat(&marker_fd).map_err(|e| io_err("stating .sb/import/.applied", e))?;
    if FileType::from_raw_mode(marker_st.st_mode) != FileType::RegularFile {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            ".sb/import/.applied is not a regular file",
        ));
    }
    let marker_bytes = read_bounded(marker_fd, MAX_MARKER_BYTES)?;

    // Row 2: the marker -> first, always: `root/work` is emptied.
    let root = openat(sb, c"root", dir_flags, Mode::empty())
        .map_err(|e| io_err("opening .sb/root", e))?;
    if fstat(&root).map_err(|e| io_err("stating .sb/root", e))?.st_dev != sb_dev {
        return Err(cross_dev(".sb/root"));
    }
    let root_work = openat(&root, c"work", dir_flags, Mode::empty())
        .map_err(|e| io_err("opening .sb/root/work", e))?;
    if fstat(&root_work).map_err(|e| io_err("stating .sb/root/work", e))?.st_dev != sb_dev {
        return Err(cross_dev(".sb/root/work"));
    }
    empty_dir(ops, root_work.as_fd(), false)?;
    drop(root_work);

    // Row 3: the marker, and `import/root` -> `root/upper` goes to `import/old-upper`,
    // or is removed when that exists; `import/root` becomes `root/upper`.
    match statat(&import, c"root", AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => {
            if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    ".sb/import/root is not a directory",
                ));
            }
            if st.st_dev != sb_dev {
                return Err(cross_dev(".sb/import/root"));
            }
            let old_upper_exists = match statat(&import, c"old-upper", AtFlags::SYMLINK_NOFOLLOW) {
                Ok(_) => true,
                Err(Errno::NOENT) => false,
                Err(e) => return Err(io_err("checking .sb/import/old-upper", e)),
            };
            match statat(&root, c"upper", AtFlags::SYMLINK_NOFOLLOW) {
                Ok(upper_st) => {
                    if FileType::from_raw_mode(upper_st.st_mode) == FileType::Directory
                        && upper_st.st_dev != sb_dev
                    {
                        return Err(cross_dev(".sb/root/upper"));
                    }
                    if old_upper_exists {
                        remove_entry(ops, root.as_fd(), c"upper")?;
                    } else {
                        ops.renameat(root.as_fd(), c"upper", import.as_fd(), c"old-upper")
                            .map_err(|e| ctx("moving .sb/root/upper aside", e))?;
                    }
                }
                Err(Errno::NOENT) => {}
                Err(e) => return Err(io_err("checking .sb/root/upper", e)),
            }
            ops.renameat(import.as_fd(), c"root", root.as_fd(), c"upper")
                .map_err(|e| ctx("moving .sb/import/root into .sb/root/upper", e))?;
        }
        Err(Errno::NOENT) => {}
        Err(e) => return Err(io_err("checking .sb/import/root", e)),
    }
    drop(root);

    // Row 4: the marker, and entries in `import/work` -> each in turn: what a new
    // sandbox has at that name in `/work` is removed, the entry takes its place.
    match openat(&import, c"work", dir_flags, Mode::empty()) {
        Ok(import_work) => {
            if fstat(&import_work).map_err(|e| io_err("stating .sb/import/work", e))?.st_dev != sb_dev {
                return Err(cross_dev(".sb/import/work"));
            }
            match statat(&import_work, c".sb", AtFlags::SYMLINK_NOFOLLOW) {
                Err(Errno::NOENT) => {}
                Err(e) => return Err(io_err("checking .sb/import/work for .sb", e)),
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        ".sb/import/work contains reserved name .sb",
                    ))
                }
            }
            // Some at a time, from the start again after each: an entry moved is gone from here, and
            // the names of all of them could be more than this guest's memory.
            loop {
                let mut names = list_dir_names(import_work.as_fd(), MOVE_BATCH)?;
                if names.is_empty() {
                    break;
                }
                names.sort();
                for name in &names {
                    let entry_st = statat(&import_work, name, AtFlags::SYMLINK_NOFOLLOW)
                        .map_err(|e| io_err("stating an import/work entry", e))?;
                    if FileType::from_raw_mode(entry_st.st_mode) == FileType::Directory
                        && entry_st.st_dev != sb_dev
                    {
                        return Err(cross_dev(".sb/import/work entry"));
                    }
                    remove_entry(ops, work, name)?;
                    ops.renameat(import_work.as_fd(), name, work, name)
                        .map_err(|e| ctx("moving an import/work entry into /work", e))?;
                }
            }
        }
        Err(Errno::NOENT) => {}
        Err(e) => return Err(io_err("opening .sb/import/work", e)),
    }

    // Row 5: the marker, and neither -> sync fs; write `.sb/imported` under another
    // name, sync and rename into place; after another sync, remove marker then rest of `import/`.

    // Sync 1: make all moves into root/upper and /work (and emptying root/work)
    // durable before writing the receipt; without this sync, a power loss could
    // commit .sb/imported while earlier renames or unlinks were still unwritten,
    // leaving a half-applied tree marked as done.
    ops.syncfs(sb).map_err(|e| ctx("syncing workspace before receipt", e))?;

    let tmp_fd = create_receipt_tmp(ops, sb)?;
    ops.write_all(tmp_fd.as_fd(), &marker_bytes)
        .map_err(|e| ctx("writing .sb/imported.tmp", e))?;
    // Sync 2: flush the receipt's data and inode before renaming it to .sb/imported;
    // without this sync, a power loss after the rename could leave .sb/imported
    // empty or half-written (directory entry committed ahead of file data).
    ops.fsync(tmp_fd.as_fd())
        .map_err(|e| ctx("syncing .sb/imported.tmp", e))?;
    drop(tmp_fd);

    ops.renameat(sb, c"imported.tmp", sb, c"imported")
        .map_err(|e| ctx("renaming .sb/imported into place", e))?;
    // Sync 3: flush the .sb directory so .sb/imported is durable before unlinking
    // .applied; without this sync, a power loss could commit the marker's removal
    // while losing the receipt's rename, causing the next boot to treat import/ as
    // unmarked, remove it, and leave no .sb/imported receipt.
    ops.fsync(sb).map_err(|e| ctx("syncing .sb after receipt rename", e))?;

    ops.unlinkat(import.as_fd(), c".applied", AtFlags::empty())
        .map_err(|e| ctx("removing .sb/import/.applied", e))?;
    empty_dir(ops, import.as_fd(), true)?;
    drop(import);
    ops.unlinkat(sb, c"import", AtFlags::REMOVEDIR)
        .map_err(|e| ctx("removing .sb/import", e))?;

    Ok(Applied::Done)
}

fn create_receipt_tmp<O: Ops>(ops: &mut O, sb: BorrowedFd<'_>) -> io::Result<OwnedFd> {
    let mode = Mode::from_raw_mode(0o600);
    match ops.create_file_excl(sb, c"imported.tmp", mode) {
        Ok(fd) => Ok(fd),
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
            // A prior cut left imported.tmp behind; unlink without following links and recreate.
            ops.unlinkat(sb, c"imported.tmp", AtFlags::empty())
                .map_err(|e| ctx("removing leftover .sb/imported.tmp", e))?;
            ops.create_file_excl(sb, c"imported.tmp", mode)
                .map_err(|e| ctx("creating .sb/imported.tmp", e))
        }
        Err(e) => Err(ctx("creating .sb/imported.tmp", e)),
    }
}

fn read_bounded(fd: OwnedFd, max: usize) -> io::Result<Vec<u8>> {
    let mut file = File::from(fd);
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match file.read(&mut buf) {
            Ok(0) => return Ok(out),
            Ok(n) => {
                if out.len() + n > max {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        ".sb/import/.applied exceeds size cap",
                    ));
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(ctx("reading .sb/import/.applied", e)),
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Names listed by this thread, for the test that a removal lists each about once.
    static LISTED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The first names in `dir`, `most` of them.
fn list_dir_names(dir: BorrowedFd<'_>, most: usize) -> io::Result<Vec<CString>> {
    seek(dir, SeekFrom::Start(0)).map_err(|e| io_err("rewinding directory", e))?;
    let mut buf = vec![MaybeUninit::<u8>::uninit(); 8192];
    let mut names = Vec::new();
    let mut raw = RawDir::new(dir, &mut buf);
    while let Some(entry) = raw.next() {
        let entry = entry.map_err(|e| io_err("reading directory entries", e))?;
        let name = entry.file_name();
        let bytes = name.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        names.push(name.to_owned());
        if names.len() == most {
            break;
        }
    }
    #[cfg(test)]
    LISTED.set(LISTED.get() + names.len());
    Ok(names)
}

/// Remove a single entry `(parent, name)` if it exists, recursively when it is a
/// directory, following no symlink and crossing no mount boundary. Never changes
/// `parent`'s own permissions.
fn remove_entry<O: Ops>(ops: &mut O, parent: BorrowedFd<'_>, name: &CStr) -> io::Result<()> {
    let parent_dev = fstat(parent).map_err(|e| io_err("stating parent directory", e))?.st_dev;
    let st = match statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => st,
        Err(Errno::NOENT) => return Ok(()),
        Err(e) => return Err(io_err("stating entry for removal", e)),
    };
    // Only check st_dev on directories: non-directories are never descended into
    // (unlinkat refuses a bind-mounted file with EBUSY), and on overlayfs regular
    // files report the backing fs's st_dev while directories share the overlay's.
    if FileType::from_raw_mode(st.st_mode) == FileType::Directory {
        if st.st_dev != parent_dev {
            return Err(cross_dev("removal target"));
        }
        let child_fd = open_dir_for_removal(ops, parent, name)?;
        let child_st = fstat(&child_fd).map_err(|e| io_err("stating directory for removal", e))?;
        if child_st.st_dev != parent_dev {
            return Err(cross_dev("removal target"));
        }
        empty_dir(ops, child_fd.as_fd(), true)?;
        drop(child_fd);
        ops.unlinkat(parent, name, AtFlags::REMOVEDIR)
            .map_err(|e| ctx("removing directory", e))
    } else {
        ops.unlinkat(parent, name, AtFlags::empty())
            .map_err(|e| ctx("unlinking entry", e))
    }
}

struct DirFrame {
    name: CString,
    ino: u64,
    fd: Option<OwnedFd>,
    /// Names listed and not yet removed. Let go with `fd`, so that a deep tree's stay few.
    batch: Vec<CString>,
}

/// Empty `dir` recursively without removing `dir` itself, following no symlink,
/// crossing no mount boundary, and coping with deep trees and mode-0 directories.
/// `allow_chmod_self` controls whether `dir` itself may be chmod'd on `EACCES`
/// (true when `dir` is about to be deleted, false for persistent dirs like `root/work`).
fn empty_dir<O: Ops>(ops: &mut O, dir: BorrowedFd<'_>, allow_chmod_self: bool) -> io::Result<()> {
    let root_dev = fstat(dir).map_err(|e| io_err("stating directory to empty", e))?.st_dev;
    let mut stack: Vec<DirFrame> = Vec::new();
    let mut open_count: usize = 0;
    let mut root_batch: Vec<CString> = Vec::new();

    loop {
        let allow_chmod_cur = !stack.is_empty() || allow_chmod_self;
        let (cur_fd, batch) = match stack.last_mut() {
            Some(f) => (f.fd.as_ref().expect("top frame always open").as_fd(), &mut f.batch),
            None => (dir, &mut root_batch),
        };

        // Listed from the start each time, so that a name is not skipped when unlinking moves the
        // directory's offsets.
        if batch.is_empty() {
            *batch = list_dir_names(cur_fd, REMOVE_BATCH)?;
        }
        let Some(name) = batch.pop() else {
            match stack.pop() {
                None => return Ok(()),
                Some(done) => {
                    let child_fd = done.fd.expect("popped frame was open");
                    open_count -= 1;
                    if let Some(parent) = stack.last_mut() {
                        if parent.fd.is_none() {
                            let pfd = reopen_parent(ops, child_fd.as_fd(), root_dev, parent.ino)?;
                            parent.fd = Some(pfd);
                            open_count += 1;
                        }
                    }
                    drop(child_fd);
                    let allow_chmod_parent = !stack.is_empty() || allow_chmod_self;
                    let parent_fd = match stack.last() {
                        Some(f) => f.fd.as_ref().expect("parent frame open").as_fd(),
                        None => dir,
                    };
                    unlink_in_dir(ops, parent_fd, &done.name, AtFlags::REMOVEDIR, allow_chmod_parent)?;
                }
            }
            continue;
        };

        let cur_fd = match stack.last() {
            Some(f) => f.fd.as_ref().expect("top frame always open").as_fd(),
            None => dir,
        };
        let Some(st) = statat_in_dir(ops, cur_fd, &name, allow_chmod_cur)? else {
            continue;
        };
        if FileType::from_raw_mode(st.st_mode) == FileType::Directory {
            if st.st_dev != root_dev {
                return Err(cross_dev("removal entry"));
            }
            if open_count >= MAX_OPEN_DIRS {
                // Evict the oldest open ancestor, never the current top frame.
                let last = stack.len().saturating_sub(1);
                if let Some(evict) = stack[..last].iter_mut().find(|f| f.fd.is_some()) {
                    evict.fd = None;
                    evict.batch = Vec::new();
                    open_count -= 1;
                }
            }
            let cur_fd = match stack.last() {
                Some(f) => f.fd.as_ref().expect("top frame always open").as_fd(),
                None => dir,
            };
            let child_fd = open_dir_for_removal(ops, cur_fd, &name)?;
            let child_st = fstat(&child_fd).map_err(|e| io_err("stating subdirectory", e))?;
            if child_st.st_dev != root_dev {
                return Err(cross_dev("removal subdirectory"));
            }
            stack.push(DirFrame { name, ino: child_st.st_ino, fd: Some(child_fd), batch: Vec::new() });
            open_count += 1;
            continue;
        }
        unlink_in_dir(ops, cur_fd, &name, AtFlags::empty(), allow_chmod_cur)?;
    }
}

fn open_dir_for_removal<O: Ops>(ops: &mut O, parent: BorrowedFd<'_>, name: &CStr) -> io::Result<OwnedFd> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match openat(parent, name, flags, Mode::empty()) {
        Ok(fd) => Ok(fd),
        Err(Errno::ACCESS) => {
            // Unprivileged callers cannot open a mode-0 dir without chmodding it first.
            // Caller already verified with AT_SYMLINK_NOFOLLOW that `name` is a real directory.
            ops.chmodat_nofollow(parent, name, Mode::from_raw_mode(0o700))
                .map_err(|e| ctx("making directory readable for removal", e))?;
            openat(parent, name, flags, Mode::empty())
                .map_err(|e| io_err("opening directory for removal", e))
        }
        Err(e) => Err(io_err("opening directory for removal", e)),
    }
}

fn statat_in_dir<O: Ops>(
    ops: &mut O,
    dir: BorrowedFd<'_>,
    name: &CStr,
    allow_chmod_dir: bool,
) -> io::Result<Option<rustix::fs::Stat>> {
    match statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => Ok(Some(st)),
        Err(Errno::NOENT) => Ok(None),
        Err(Errno::ACCESS) if allow_chmod_dir => {
            // A mode-0400 dir can be opened and read, but needs +x to stat children.
            ops.fchmod(dir, Mode::from_raw_mode(0o700))
                .map_err(|e| ctx("making directory searchable for removal", e))?;
            match statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => Ok(Some(st)),
                Err(Errno::NOENT) => Ok(None),
                Err(e) => Err(io_err("stating entry during removal", e)),
            }
        }
        Err(e) => Err(io_err("stating entry during removal", e)),
    }
}

fn unlink_in_dir<O: Ops>(
    ops: &mut O,
    dir: BorrowedFd<'_>,
    name: &CStr,
    flags: AtFlags,
    allow_chmod_dir: bool,
) -> io::Result<()> {
    match ops.unlinkat(dir, name, flags) {
        Ok(()) => Ok(()),
        Err(e) if allow_chmod_dir && e.raw_os_error() == Some(libc::EACCES) => {
            ops.fchmod(dir, Mode::from_raw_mode(0o700))
                .map_err(|e| ctx("making directory writable for removal", e))?;
            ops.unlinkat(dir, name, flags)
                .map_err(|e| ctx("unlinking entry during removal", e))
        }
        Err(e) => Err(ctx("unlinking entry during removal", e)),
    }
}

fn reopen_parent<O: Ops>(
    ops: &mut O,
    child_fd: BorrowedFd<'_>,
    root_dev: u64,
    expected_ino: u64,
) -> io::Result<OwnedFd> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let pfd = match openat(child_fd, c"..", flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::ACCESS) => {
            ops.fchmod(child_fd, Mode::from_raw_mode(0o700))
                .map_err(|e| ctx("making directory searchable to ascend", e))?;
            openat(child_fd, c"..", flags, Mode::empty())
                .map_err(|e| io_err("reopening parent directory", e))?
        }
        Err(e) => return Err(io_err("reopening parent directory", e)),
    };
    let st = fstat(&pfd).map_err(|e| io_err("stating reopened parent directory", e))?;
    if st.st_dev != root_dev {
        return Err(cross_dev("reopened parent directory"));
    }
    if st.st_ino != expected_ino {
        return Err(io::Error::other("parent directory changed during removal"));
    }
    Ok(pfd)
}

fn io_err(what: &'static str, err: Errno) -> io::Error {
    ctx(what, io::Error::from(err))
}

fn ctx(what: &'static str, err: io::Error) -> io::Error {
    match err.raw_os_error() {
        Some(code) => io::Error::new(err.kind(), format!("{what}: os error {code}")),
        None => io::Error::new(err.kind(), format!("{what}: {err}")),
    }
}

fn cross_dev(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::CrossesDevices, format!("{what} crosses a mount point"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::fs;
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    struct TempWs {
        base: PathBuf,
        work: PathBuf,
        sb: PathBuf,
        outside: PathBuf,
    }

    impl TempWs {
        fn new(tag: &str) -> Self {
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let base = std::env::temp_dir().join(format!(
                "hostside-bundle-apply-{tag}-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&base);
            let work = base.join("work");
            let sb = work.join(".sb");
            let outside = base.join("outside");
            fs::create_dir_all(sb.join("root/upper")).unwrap();
            fs::create_dir_all(sb.join("root/work")).unwrap();
            fs::create_dir_all(&outside).unwrap();
            Self { base, work, sb, outside }
        }

        fn open_fds(&self) -> (OwnedFd, OwnedFd) {
            let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let work = openat(rustix::fs::CWD, &self.work, flags, Mode::empty()).unwrap();
            let sb = openat(&work, c".sb", flags, Mode::empty()).unwrap();
            (sb, work)
        }

        /// Simulate `agent_dirs()` on a subsequent boot (recreates empty root/upper and root/work).
        fn simulate_agent_dirs(&self) {
            let _ = fs::create_dir_all(self.sb.join("root/upper"));
            let _ = fs::create_dir_all(self.sb.join("root/work"));
        }
    }

    impl Drop for TempWs {
        fn drop(&mut self) {
            // Make sure any mode-0 dirs left by an intentional failure test can be cleaned up.
            if self.base.exists() {
                if let Ok(fd) = openat(
                    rustix::fs::CWD,
                    &self.base,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                ) {
                    let _ = empty_dir(&mut RealOps, fd.as_fd(), true);
                }
                let _ = fs::remove_dir_all(&self.base);
            }
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    enum EntrySnap {
        File(Vec<u8>, u32),
        Dir(u32),
        Symlink(PathBuf),
    }

    fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, EntrySnap> {
        fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<PathBuf, EntrySnap>) {
            let mut entries: Vec<_> = fs::read_dir(cur).unwrap().map(|e| e.unwrap()).collect();
            entries.sort_by_key(|e| e.file_name());
            for entry in entries {
                let path = entry.path();
                let rel = path.strip_prefix(base).unwrap().to_path_buf();
                let md = fs::symlink_metadata(&path).unwrap();
                let ft = md.file_type();
                if ft.is_symlink() {
                    out.insert(rel, EntrySnap::Symlink(fs::read_link(&path).unwrap()));
                } else if ft.is_dir() {
                    out.insert(rel, EntrySnap::Dir(md.mode() & 0o7777));
                    walk(base, &path, out);
                } else {
                    out.insert(rel, EntrySnap::File(fs::read(&path).unwrap(), md.mode() & 0o7777));
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(root, root, &mut out);
        out
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum OpLog {
        Unlink(String, bool),
        Rename(String, String),
        Fchmod,
        ChmodAt(String),
        CreateExcl(String),
        WriteAll,
        Fsync,
        Syncfs,
    }

    /// Counts and logs every mutating op, optionally failing the `fail_at`-th op (1-based).
    struct InstrumentedOps {
        count: usize,
        fail_at: Option<usize>,
        partial_write_on_fail: bool,
        log: Vec<OpLog>,
    }

    impl InstrumentedOps {
        fn recording() -> Self {
            Self { count: 0, fail_at: None, partial_write_on_fail: false, log: Vec::new() }
        }

        fn fail_at(n: usize) -> Self {
            Self { count: 0, fail_at: Some(n), partial_write_on_fail: false, log: Vec::new() }
        }

        fn bump(&mut self, entry: OpLog) -> io::Result<()> {
            self.count += 1;
            self.log.push(entry);
            if self.fail_at == Some(self.count) {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            }
            Ok(())
        }
    }

    impl Ops for InstrumentedOps {
        fn unlinkat(&mut self, dir: BorrowedFd<'_>, name: &CStr, flags: AtFlags) -> io::Result<()> {
            self.bump(OpLog::Unlink(name.to_string_lossy().into_owned(), flags.contains(AtFlags::REMOVEDIR)))?;
            RealOps.unlinkat(dir, name, flags)
        }

        fn renameat(
            &mut self,
            old_dir: BorrowedFd<'_>,
            old_name: &CStr,
            new_dir: BorrowedFd<'_>,
            new_name: &CStr,
        ) -> io::Result<()> {
            self.bump(OpLog::Rename(
                old_name.to_string_lossy().into_owned(),
                new_name.to_string_lossy().into_owned(),
            ))?;
            RealOps.renameat(old_dir, old_name, new_dir, new_name)
        }

        fn fchmod(&mut self, fd: BorrowedFd<'_>, mode: Mode) -> io::Result<()> {
            self.bump(OpLog::Fchmod)?;
            RealOps.fchmod(fd, mode)
        }

        fn chmodat_nofollow(&mut self, dir: BorrowedFd<'_>, name: &CStr, mode: Mode) -> io::Result<()> {
            self.bump(OpLog::ChmodAt(name.to_string_lossy().into_owned()))?;
            RealOps.chmodat_nofollow(dir, name, mode)
        }

        fn create_file_excl(&mut self, dir: BorrowedFd<'_>, name: &CStr, mode: Mode) -> io::Result<OwnedFd> {
            self.bump(OpLog::CreateExcl(name.to_string_lossy().into_owned()))?;
            RealOps.create_file_excl(dir, name, mode)
        }

        fn write_all(&mut self, fd: BorrowedFd<'_>, data: &[u8]) -> io::Result<()> {
            self.count += 1;
            self.log.push(OpLog::WriteAll);
            if self.fail_at == Some(self.count) {
                if self.partial_write_on_fail && !data.is_empty() {
                    let _ = RealOps.write_all(fd, &data[..data.len() / 2]);
                }
                return Err(io::Error::from_raw_os_error(libc::EIO));
            }
            RealOps.write_all(fd, data)
        }

        fn fsync(&mut self, fd: BorrowedFd<'_>) -> io::Result<()> {
            self.bump(OpLog::Fsync)?;
            RealOps.fsync(fd)
        }

        fn syncfs(&mut self, fd: BorrowedFd<'_>) -> io::Result<()> {
            self.bump(OpLog::Syncfs)?;
            RealOps.syncfs(fd)
        }
    }

    /// Simulates a workspace mounted read-only: every mutating op fails with EROFS.
    struct ReadOnlyOps;

    impl Ops for ReadOnlyOps {
        fn unlinkat(&mut self, _: BorrowedFd<'_>, _: &CStr, _: AtFlags) -> io::Result<()> {
            Err(io::Error::from_raw_os_error(libc::EROFS))
        }
        fn renameat(&mut self, _: BorrowedFd<'_>, _: &CStr, _: BorrowedFd<'_>, _: &CStr) -> io::Result<()> {
            Err(io::Error::from_raw_os_error(libc::EROFS))
        }
        fn fchmod(&mut self, _: BorrowedFd<'_>, _: Mode) -> io::Result<()> {
            Err(io::Error::from_raw_os_error(libc::EROFS))
        }
        fn chmodat_nofollow(&mut self, _: BorrowedFd<'_>, _: &CStr, _: Mode) -> io::Result<()> {
            Err(io::Error::from_raw_os_error(libc::EROFS))
        }
        fn create_file_excl(&mut self, _: BorrowedFd<'_>, _: &CStr, _: Mode) -> io::Result<OwnedFd> {
            Err(io::Error::from_raw_os_error(libc::EROFS))
        }
        fn write_all(&mut self, _: BorrowedFd<'_>, _: &[u8]) -> io::Result<()> {
            Err(io::Error::from_raw_os_error(libc::EROFS))
        }
        fn fsync(&mut self, _: BorrowedFd<'_>) -> io::Result<()> {
            Err(io::Error::from_raw_os_error(libc::EROFS))
        }
        fn syncfs(&mut self, _: BorrowedFd<'_>) -> io::Result<()> {
            // syncfs on a read-only mount can succeed in Linux; subsequent writes still fail with EROFS.
            Ok(())
        }
    }

    /// Build a rich workspace fixture covering every row of the table, mode-0 dirs,
    /// planted symlinks, and unrelated files that must survive.
    fn populate_full_fixture(ws: &TempWs, with_old_upper: bool) {
        // Outside sentinel that no symlink removal may touch.
        fs::write(ws.outside.join("sentinel"), b"do not touch").unwrap();

        // Existing root/work (including an overlayfs-style mode-0 subdirectory).
        let rw_sub = ws.sb.join("root/work/work");
        fs::create_dir(&rw_sub).unwrap();
        fs::write(rw_sub.join("stale"), b"old work").unwrap();
        fs::set_permissions(&rw_sub, fs::Permissions::from_mode(0o000)).unwrap();

        // Existing root/upper.
        fs::create_dir_all(ws.sb.join("root/upper/etc")).unwrap();
        fs::write(ws.sb.join("root/upper/etc/old"), b"old upper").unwrap();

        // Existing /work entries:
        // - `project`: a dir with a nested symlink pointing outside
        fs::create_dir_all(ws.work.join("project/sub")).unwrap();
        fs::write(ws.work.join("project/sub/old.txt"), b"old proj").unwrap();
        symlink(&ws.outside, ws.work.join("project/escape")).unwrap();
        // - `replace_file`: a file replaced by a dir
        fs::write(ws.work.join("replace_file"), b"was file").unwrap();
        // - `planted_link`: a symlink planted at a name being moved, pointing at outside
        symlink(&ws.outside, ws.work.join("planted_link")).unwrap();
        // - `planted_sb_link`: a symlink planted at a name being moved, pointing at .sb
        symlink(&ws.sb, ws.work.join("planted_sb_link")).unwrap();
        // - `keep_me`: not in import/work, must remain untouched
        fs::write(ws.work.join("keep_me"), b"stay").unwrap();

        // Staged import/.applied, import/root, import/work.
        let imp = ws.sb.join("import");
        fs::create_dir_all(imp.join("root/usr/local/bin")).unwrap();
        fs::write(imp.join("root/usr/local/bin/tool"), b"new bin").unwrap();
        symlink("/usr/local/bin/tool", imp.join("root/usr/local/bin/link")).unwrap();

        fs::create_dir_all(imp.join("work/project")).unwrap();
        fs::write(imp.join("work/project/new.txt"), b"imported proj").unwrap();
        fs::create_dir_all(imp.join("work/replace_file/inner")).unwrap();
        fs::write(imp.join("work/replace_file/inner/f"), b"now a dir").unwrap();
        fs::write(imp.join("work/planted_link"), b"replaced symlink").unwrap();
        fs::create_dir_all(imp.join("work/planted_sb_link")).unwrap();
        fs::write(imp.join("work/planted_sb_link/ok"), b"replaced sb link").unwrap();
        fs::write(imp.join("work/brand_new"), b"fresh").unwrap();

        if with_old_upper {
            fs::create_dir_all(imp.join("old-upper/deep")).unwrap();
            fs::write(imp.join("old-upper/deep/leftover"), b"prev upper").unwrap();
        }

        let marker = br#"{"sandbox":"sw-dev-4","exported_at":"2026-12-22T21:00:00Z"}"#;
        fs::write(imp.join(".applied"), marker).unwrap();
    }

    #[test]
    fn no_import_does_nothing_and_zero_mutations() {
        let ws = TempWs::new("nothing");
        fs::write(ws.work.join("hello"), b"world").unwrap();
        fs::write(ws.sb.join("root/upper/file"), b"keep").unwrap();
        fs::write(ws.sb.join("root/work/left"), b"keep").unwrap();
        let before = snapshot_tree(&ws.work);

        let (sb, work) = ws.open_fds();
        let mut ops = InstrumentedOps::recording();
        assert_eq!(apply_with(sb.as_fd(), work.as_fd(), &mut ops).unwrap(), Applied::Nothing);
        assert_eq!(ops.count, 0, "no mutating syscalls when .sb/import is absent");
        assert_eq!(snapshot_tree(&ws.work), before);
    }

    #[test]
    fn row1_unmarked_import_is_removed_without_following_links() {
        let ws = TempWs::new("row1");
        fs::write(ws.outside.join("sentinel"), b"safe").unwrap();
        fs::write(ws.sb.join("root/upper/keep"), b"upper").unwrap();
        fs::write(ws.sb.join("root/work/keep"), b"work").unwrap();
        fs::write(ws.work.join("keep"), b"user").unwrap();

        let imp = ws.sb.join("import");
        let zero = imp.join("nested/zero");
        fs::create_dir_all(&zero).unwrap();
        fs::write(zero.join("f"), b"x").unwrap();
        symlink(&ws.outside, imp.join("nested/link_out")).unwrap();
        fs::set_permissions(&zero, fs::Permissions::from_mode(0o000)).unwrap();

        let (sb, work) = ws.open_fds();
        assert_eq!(apply(&sb, &work).unwrap(), Applied::Removed);
        assert!(!imp.exists());
        assert!(!ws.sb.join("imported").exists());
        assert_eq!(fs::read(ws.outside.join("sentinel")).unwrap(), b"safe");
        assert_eq!(fs::read(ws.sb.join("root/upper/keep")).unwrap(), b"upper");
        assert_eq!(fs::read(ws.sb.join("root/work/keep")).unwrap(), b"work");
        assert_eq!(fs::read(ws.work.join("keep")).unwrap(), b"user");
    }

    #[test]
    fn full_apply_follows_table_and_sync_order() {
        let ws = TempWs::new("full");
        populate_full_fixture(&ws, false);
        let (sb, work) = ws.open_fds();
        let mut ops = InstrumentedOps::recording();
        assert_eq!(apply_with(sb.as_fd(), work.as_fd(), &mut ops).unwrap(), Applied::Done);

        // Check final state.
        assert!(!ws.sb.join("import").exists());
        assert_eq!(
            fs::read(ws.sb.join("imported")).unwrap(),
            br#"{"sandbox":"sw-dev-4","exported_at":"2026-12-22T21:00:00Z"}"#
        );
        assert!(fs::read_dir(ws.sb.join("root/work")).unwrap().next().is_none());
        assert_eq!(fs::read(ws.sb.join("root/upper/usr/local/bin/tool")).unwrap(), b"new bin");
        assert!(!ws.sb.join("root/upper/etc/old").exists());
        assert_eq!(fs::read(ws.work.join("project/new.txt")).unwrap(), b"imported proj");
        assert!(!ws.work.join("project/sub").exists());
        assert_eq!(fs::read(ws.work.join("replace_file/inner/f")).unwrap(), b"now a dir");
        assert_eq!(fs::read(ws.work.join("planted_link")).unwrap(), b"replaced symlink");
        assert_eq!(fs::read(ws.work.join("planted_sb_link/ok")).unwrap(), b"replaced sb link");
        assert_eq!(fs::read(ws.work.join("brand_new")).unwrap(), b"fresh");
        assert_eq!(fs::read(ws.work.join("keep_me")).unwrap(), b"stay");
        // Planted symlinks were unlinked, never followed.
        assert_eq!(fs::read(ws.outside.join("sentinel")).unwrap(), b"do not touch");

        // Verify the exact sync order in Row 5:
        // moves < syncfs < create(imported.tmp) < write < fsync(tmp) < rename(imported.tmp->imported) < fsync(sb) < unlink(.applied) < rmdir(import)
        let pos = |p: &dyn Fn(&OpLog) -> bool| ops.log.iter().position(p).unwrap();
        let rpos = |p: &dyn Fn(&OpLog) -> bool| ops.log.iter().rposition(p).unwrap();

        let last_move = rpos(&|o| matches!(o, OpLog::Rename(_, dst) if dst != "imported"));
        let syncfs_idx = pos(&|o| matches!(o, OpLog::Syncfs));
        let create_tmp = pos(&|o| matches!(o, OpLog::CreateExcl(n) if n == "imported.tmp"));
        let write_tmp = pos(&|o| matches!(o, OpLog::WriteAll));
        let fsync_tmp = ops.log[write_tmp..].iter().position(|o| matches!(o, OpLog::Fsync)).unwrap() + write_tmp;
        let rename_receipt = pos(&|o| matches!(o, OpLog::Rename(s, d) if s == "imported.tmp" && d == "imported"));
        let fsync_sb = ops.log[rename_receipt..].iter().position(|o| matches!(o, OpLog::Fsync)).unwrap() + rename_receipt;
        let unlink_marker = pos(&|o| matches!(o, OpLog::Unlink(n, false) if n == ".applied"));
        let rmdir_import = rpos(&|o| matches!(o, OpLog::Unlink(n, true) if n == "import"));

        assert!(last_move < syncfs_idx, "syncfs must follow all moves");
        assert!(syncfs_idx < create_tmp, "receipt temp created after syncfs");
        assert!(create_tmp < write_tmp && write_tmp < fsync_tmp, "receipt written then fsynced");
        assert!(fsync_tmp < rename_receipt, "receipt fsynced before rename");
        assert!(rename_receipt < fsync_sb, "sb fsynced after receipt rename");
        assert!(fsync_sb < unlink_marker, "marker removed only after sb fsync");
        assert!(unlink_marker < rmdir_import, "rest of import/ removed after marker");
    }

    #[test]
    fn cut_after_every_mutating_step_recovers_to_identical_tree() {
        for with_old_upper in [false, true] {
            for simulate_reboot_agent_dirs in [false, true] {
                // Baseline uncut run.
                let base_ws = TempWs::new("cut-base");
                populate_full_fixture(&base_ws, with_old_upper);
                let (sb, work) = base_ws.open_fds();
                let mut rec = InstrumentedOps::recording();
                assert_eq!(apply_with(sb.as_fd(), work.as_fd(), &mut rec).unwrap(), Applied::Done);
                let expected = snapshot_tree(&base_ws.work);
                let total = rec.count;
                assert!(total > 15, "expected many mutating steps, got {total}");

                // Fail at every single mutating step 1..=total, then run apply again.
                for cut in 1..=total {
                    let ws = TempWs::new("cut-step");
                    populate_full_fixture(&ws, with_old_upper);
                    let (sb, work) = ws.open_fds();
                    let mut fail_ops = InstrumentedOps::fail_at(cut);
                    fail_ops.partial_write_on_fail = true;
                    let err = apply_with(sb.as_fd(), work.as_fd(), &mut fail_ops)
                        .expect_err(&format!("cut {cut}/{total} must fail"));
                    assert!(
                        err.to_string().contains(&format!("os error {}", libc::EIO)),
                        "expected injected EIO at cut {cut}, got {err}"
                    );
                    drop((sb, work));

                    if simulate_reboot_agent_dirs {
                        ws.simulate_agent_dirs();
                    }

                    let (sb, work) = ws.open_fds();
                    let res = apply(&sb, &work).unwrap_or_else(|e| {
                        panic!(
                            "retry failed after cut {cut}/{total} (old_upper={with_old_upper}, agent_dirs={simulate_reboot_agent_dirs}): {e}"
                        )
                    });
                    assert!(
                        matches!(res, Applied::Done | Applied::Removed),
                        "unexpected result after cut {cut}: {res:?}"
                    );
                    assert_eq!(
                        snapshot_tree(&ws.work),
                        expected,
                        "tree mismatch after cut {cut}/{total} (old_upper={with_old_upper}, agent_dirs={simulate_reboot_agent_dirs})"
                    );
                    assert_eq!(fs::read(ws.outside.join("sentinel")).unwrap(), b"do not touch");
                }
            }
        }
    }

    #[test]
    fn cut_after_every_step_of_unmarked_removal_recovers() {
        let setup = |ws: &TempWs| {
            fs::write(ws.outside.join("sentinel"), b"ok").unwrap();
            let imp = ws.sb.join("import");
            fs::create_dir_all(imp.join("a/b/c")).unwrap();
            fs::write(imp.join("a/b/c/f"), b"1").unwrap();
            symlink(&ws.outside, imp.join("a/link")).unwrap();
            fs::set_permissions(imp.join("a/b/c"), fs::Permissions::from_mode(0o000)).unwrap();
        };

        let base_ws = TempWs::new("unmarked-base");
        setup(&base_ws);
        let (sb, work) = base_ws.open_fds();
        let mut rec = InstrumentedOps::recording();
        assert_eq!(apply_with(sb.as_fd(), work.as_fd(), &mut rec).unwrap(), Applied::Removed);
        let expected = snapshot_tree(&base_ws.work);
        let total = rec.count;
        assert!(total >= 5);

        for cut in 1..=total {
            let ws = TempWs::new("unmarked-cut");
            setup(&ws);
            let (sb, work) = ws.open_fds();
            let mut fail_ops = InstrumentedOps::fail_at(cut);
            assert!(apply_with(sb.as_fd(), work.as_fd(), &mut fail_ops).is_err());
            assert_eq!(apply(&sb, &work).unwrap(), Applied::Removed);
            assert_eq!(snapshot_tree(&ws.work), expected);
            assert_eq!(fs::read(ws.outside.join("sentinel")).unwrap(), b"ok");
        }
    }

    #[test]
    fn second_import_after_first_replaces_receipt_and_trees() {
        let ws = TempWs::new("second");
        // First import.
        let imp = ws.sb.join("import");
        fs::create_dir_all(imp.join("root/etc")).unwrap();
        fs::write(imp.join("root/etc/ver"), b"v1").unwrap();
        fs::create_dir_all(imp.join("work/app")).unwrap();
        fs::write(imp.join("work/app/data"), b"d1").unwrap();
        let m1 = br#"{"sandbox":"first","exported_at":"2026-12-22T01:00:00Z"}"#;
        fs::write(imp.join(".applied"), m1).unwrap();

        let (sb, work) = ws.open_fds();
        assert_eq!(apply(&sb, &work).unwrap(), Applied::Done);
        assert_eq!(fs::read(ws.sb.join("imported")).unwrap(), m1);
        assert_eq!(fs::read(ws.sb.join("root/upper/etc/ver")).unwrap(), b"v1");
        assert_eq!(fs::read(ws.work.join("app/data")).unwrap(), b"d1");

        // Second import after first (overlayfs also recreated a mode-0 workdir child).
        let rw_sub = ws.sb.join("root/work/work");
        fs::create_dir(&rw_sub).unwrap();
        fs::set_permissions(&rw_sub, fs::Permissions::from_mode(0o000)).unwrap();

        fs::create_dir_all(imp.join("root/etc")).unwrap();
        fs::write(imp.join("root/etc/ver"), b"v2").unwrap();
        fs::create_dir_all(imp.join("work/app")).unwrap();
        fs::write(imp.join("work/app/data"), b"d2").unwrap();
        fs::write(imp.join("work/extra"), b"e2").unwrap();
        let m2 = br#"{"sandbox":"second","exported_at":"2026-12-22T02:00:00Z"}"#;
        fs::write(imp.join(".applied"), m2).unwrap();

        assert_eq!(apply(&sb, &work).unwrap(), Applied::Done);
        assert!(!imp.exists());
        assert_eq!(fs::read(ws.sb.join("imported")).unwrap(), m2);
        assert_eq!(fs::read(ws.sb.join("root/upper/etc/ver")).unwrap(), b"v2");
        assert_eq!(fs::read(ws.work.join("app/data")).unwrap(), b"d2");
        assert_eq!(fs::read(ws.work.join("extra")).unwrap(), b"e2");
        assert!(fs::read_dir(ws.sb.join("root/work")).unwrap().next().is_none());
    }

    #[test]
    fn old_upper_already_present_even_as_file_or_symlink() {
        for kind in ["dir", "file", "symlink"] {
            let ws = TempWs::new(&format!("old-upper-{kind}"));
            fs::write(ws.outside.join("sentinel"), b"safe").unwrap();
            fs::write(ws.sb.join("root/upper/old"), b"old").unwrap();

            let imp = ws.sb.join("import");
            fs::create_dir_all(imp.join("root")).unwrap();
            fs::write(imp.join("root/new"), b"new").unwrap();
            match kind {
                "dir" => {
                    fs::create_dir_all(imp.join("old-upper/sub")).unwrap();
                    fs::write(imp.join("old-upper/sub/f"), b"x").unwrap();
                }
                "file" => fs::write(imp.join("old-upper"), b"stray").unwrap(),
                "symlink" => symlink(&ws.outside, imp.join("old-upper")).unwrap(),
                _ => unreachable!(),
            }
            fs::write(imp.join(".applied"), br#"{"sandbox":"s","exported_at":"t"}"#).unwrap();

            let (sb, work) = ws.open_fds();
            assert_eq!(apply(&sb, &work).unwrap(), Applied::Done);
            assert!(!imp.exists());
            assert_eq!(fs::read(ws.sb.join("root/upper/new")).unwrap(), b"new");
            assert!(!ws.sb.join("root/upper/old").exists());
            assert_eq!(fs::read(ws.outside.join("sentinel")).unwrap(), b"safe");
        }
    }

    #[test]
    fn reserved_dot_sb_in_import_work_is_an_error() {
        let ws = TempWs::new("dot-sb");
        fs::write(ws.work.join("keep"), b"orig").unwrap();

        let imp = ws.sb.join("import");
        fs::create_dir_all(imp.join("work/.sb")).unwrap();
        fs::write(imp.join("work/aaa"), b"should not move").unwrap();
        fs::write(imp.join(".applied"), br#"{"sandbox":"s","exported_at":"t"}"#).unwrap();

        let (sb, work) = ws.open_fds();
        let err = apply(&sb, &work).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        // Neither `.sb` nor `aaa` was moved into `/work`.
        assert!(!ws.work.join("aaa").exists());
        assert_eq!(fs::read(ws.work.join("keep")).unwrap(), b"orig");
        assert!(ws.sb.is_dir());
    }

    #[test]
    fn deep_tree_and_mode_zero_dirs_removed_beyond_fd_window() {
        let ws = TempWs::new("deep");
        // Build a tree 120 levels deep (far above MAX_OPEN_DIRS = 32) with mode 0000,
        // 0400, and 0500 directories embedded along the chain.
        let mut cur = ws.sb.join("import/deep");
        fs::create_dir_all(&cur).unwrap();
        let mut restrict = Vec::new();
        for i in 0..120 {
            cur = cur.join(format!("d{i}"));
            fs::create_dir(&cur).unwrap();
            fs::write(cur.join("leaf"), b"x").unwrap();
            if i == 10 || i == 60 || i == 119 {
                restrict.push((cur.clone(), 0o000));
            } else if i == 40 {
                restrict.push((cur.clone(), 0o400));
            } else if i == 80 {
                restrict.push((cur.clone(), 0o500));
            }
        }
        // Apply restrictive modes bottom-up so parent chmod doesn't block child chmod.
        for (p, mode) in restrict.into_iter().rev() {
            fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
        }

        let (sb, work) = ws.open_fds();
        assert_eq!(apply(&sb, &work).unwrap(), Applied::Removed);
        assert!(!ws.sb.join("import").exists());
    }

    #[test]
    fn read_only_workspace_behaviour() {
        // Without import: no difference (Ok(Nothing)).
        let ws = TempWs::new("ro-none");
        let (sb, work) = ws.open_fds();
        assert_eq!(apply_with(sb.as_fd(), work.as_fd(), &mut ReadOnlyOps).unwrap(), Applied::Nothing);

        // With unmarked import: boot fault (EROFS).
        fs::create_dir(ws.sb.join("import")).unwrap();
        let err = apply_with(sb.as_fd(), work.as_fd(), &mut ReadOnlyOps).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ReadOnlyFilesystem);

        // With marked import (even with empty root/work and no root/work moves): boot fault (EROFS).
        fs::write(ws.sb.join("import/.applied"), br#"{"sandbox":"s","exported_at":"t"}"#).unwrap();
        let err = apply_with(sb.as_fd(), work.as_fd(), &mut ReadOnlyOps).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ReadOnlyFilesystem);
    }

    #[test]
    fn hostile_import_shapes_are_refused() {
        // `.sb/import` is a symlink -> refused without touching target.
        let ws = TempWs::new("hostile-imp-link");
        fs::write(ws.outside.join("keep"), b"ok").unwrap();
        symlink(&ws.outside, ws.sb.join("import")).unwrap();
        let (sb, work) = ws.open_fds();
        assert!(apply(&sb, &work).is_err());
        assert_eq!(fs::read(ws.outside.join("keep")).unwrap(), b"ok");

        // `.sb/import/.applied` is a symlink -> refused.
        let ws = TempWs::new("hostile-marker-link");
        fs::write(ws.outside.join("m"), b"{}").unwrap();
        fs::create_dir(ws.sb.join("import")).unwrap();
        symlink(ws.outside.join("m"), ws.sb.join("import/.applied")).unwrap();
        let (sb, work) = ws.open_fds();
        assert!(apply(&sb, &work).is_err());

        // `.sb/import/.applied` is a directory -> refused.
        let ws = TempWs::new("hostile-marker-dir");
        fs::create_dir_all(ws.sb.join("import/.applied")).unwrap();
        let (sb, work) = ws.open_fds();
        assert_eq!(apply(&sb, &work).unwrap_err().kind(), io::ErrorKind::InvalidData);

        // `.sb/import/root` is a symlink -> refused.
        let ws = TempWs::new("hostile-root-link");
        fs::create_dir(ws.sb.join("import")).unwrap();
        fs::write(ws.sb.join("import/.applied"), b"{}").unwrap();
        symlink(&ws.outside, ws.sb.join("import/root")).unwrap();
        let (sb, work) = ws.open_fds();
        assert_eq!(apply(&sb, &work).unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(fs::read(ws.outside.join("keep")).ok(), None);

        // `.sb/import/.applied` over size cap -> refused.
        let ws = TempWs::new("hostile-marker-big");
        fs::create_dir(ws.sb.join("import")).unwrap();
        fs::write(ws.sb.join("import/.applied"), vec![b'a'; MAX_MARKER_BYTES + 1]).unwrap();
        let (sb, work) = ws.open_fds();
        assert_eq!(apply(&sb, &work).unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn cross_mount_is_refused() {
        let ws = TempWs::new("cross-mount");
        fs::create_dir(ws.sb.join("import")).unwrap();
        let (sb, _work) = ws.open_fds();
        let proc_fd = openat(
            rustix::fs::CWD,
            c"/proc",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let err = apply(&sb, &proc_fd).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::CrossesDevices);
        // Nothing was removed because the mount check tripped first.
        assert!(ws.sb.join("import").is_dir());
    }

    /// A directory of many directories is not listed again from its start after each: the boot
    /// that removes a cut import has 30 s.
    #[test]
    fn a_removal_lists_each_name_about_once() {
        let ws = TempWs::new("listed");
        let import = ws.sb.join("import");
        let mut made = 0;
        for i in 0..1000 {
            let d = import.join(format!("work/flat/d{i}"));
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("f"), b"").unwrap();
            fs::write(import.join(format!("work/flat/f{i}")), b"").unwrap();
            made += 3;
        }
        let (sb, work) = ws.open_fds();
        LISTED.set(0);
        assert_eq!(apply(&sb, &work).unwrap(), Applied::Removed);
        assert!(!import.exists());
        let listed = LISTED.get();
        assert!(listed <= made + 10, "{listed} names listed for {made} entries");
    }

    #[test]
    fn more_entries_than_a_batch_are_all_moved() {
        let ws = TempWs::new("batches");
        let imp = ws.sb.join("import");
        fs::create_dir_all(imp.join("work")).unwrap();
        let n = 2 * MOVE_BATCH + 7;
        for i in 0..n {
            fs::write(imp.join(format!("work/n{i}")), i.to_string()).unwrap();
        }
        fs::create_dir_all(ws.work.join("n5/x")).unwrap();
        fs::write(imp.join(".applied"), b"{}").unwrap();
        let (sb, work) = ws.open_fds();
        assert_eq!(apply(&sb, &work).unwrap(), Applied::Done);
        for i in 0..n {
            assert_eq!(fs::read_to_string(ws.work.join(format!("n{i}"))).unwrap(), i.to_string());
        }
        assert!(!imp.exists());
    }

    #[test]
    fn chmodat_nofollow_does_not_follow_symlinks() {
        let ws = TempWs::new("chmod-nofollow");
        let target = ws.outside.join("secret");
        fs::write(&target, b"x").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&target, ws.work.join("link")).unwrap();
        let (_sb, work) = ws.open_fds();
        let err = RealOps.chmodat_nofollow(work.as_fd(), c"link", Mode::from_raw_mode(0o700));
        assert!(err.is_err());
        assert_eq!(fs::symlink_metadata(&target).unwrap().mode() & 0o777, 0o600);
    }
}
