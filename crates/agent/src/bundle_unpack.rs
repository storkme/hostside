//! Streaming unpacker for workspace bundles (docs/proposals/0018, §4).
//!
//! Consumes a bundle through [`crate::bundle_read::Reader`], creating every entry beneath an
//! existing empty directory descriptor without ever following symlinks or replacing existing paths.
//!
//! ## Pending directory memory
//!
//! Every directory's owner, mode, mtime, and creation-sensitive xattrs (`system.posix_acl_*`,
//! `security.*`, and any namespace outside `user.*`/`trusted.*`) are deferred until after its
//! children are written, then applied bottom-up so a `0500` or `0000` directory does not block its
//! own children and a `system.posix_acl_default` is not inherited by children created inside it.
//! `user.*` and `trusted.*` xattrs on directories are set immediately at `mkdirat` time because
//! child creation, `fchown`, `fchmod`, and `futimens` neither depend on nor alter them.
//!
//! Each pending directory is 32 bytes (`PendingDir`) plus its basename (not full path) in a single
//! contiguous `names: Vec<u8>` arena. These two and the deferred xattrs together are held to
//! [`PENDING_MAX`], about three million directories of ordinary names; a bundle past it is refused,
//! or a file of a megabyte could take all of a guest's memory. Beside them:
//! - `dir_index` (during unpack only, dropped before finalizing): `u32` slots, 32 MiB at that many
//! - open parent fd cache: bounded to 64 descriptors.

use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::fmt;
use std::fs::File;
use std::hash::{BuildHasher, Hasher};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};

use rustix::fs::{
    self, AtFlags, Dir, FileType, Mode, OFlags, Timespec, Timestamps, XattrFlags, UTIME_OMIT,
};
use rustix::io::Errno;
use rustix::process::{Gid, Uid};
use serde::Serialize;

use crate::bundle_entry::{Entry, Kind};
use crate::bundle_read::{self, Refusal, MAX_NAME};

pub use crate::bundle_read::Stats;

const NO_PARENT: u32 = u32::MAX;
const FD_CACHE_CAP: usize = 64;
/// See the head of this file.
const PENDING_MAX: usize = 128 * 1024 * 1024;
/// What an xattr costs beside its bytes: two `Vec`s and their allocations.
const XATTR_COST: usize = 80;
const COPY_BUF_LEN: usize = 64 * 1024;
const DISPLAY_NAME_LIMIT: usize = 256;

type XattrList = Vec<(Vec<u8>, Vec<u8>)>;
type DeferredXattrs = HashMap<u32, XattrList>;

/// Why unpacking failed: a plain sentence naming the offending path (escaped) when one applies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnpackError(String);

impl UnpackError {
    pub fn message(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for UnpackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UnpackError {}

impl From<Refusal> for UnpackError {
    fn from(r: Refusal) -> Self {
        Self(r.message().to_owned())
    }
}

#[derive(Serialize)]
struct AppliedMarker<'a> {
    sandbox: &'a str,
    exported_at: &'a str,
}

#[derive(Clone, Copy)]
struct PendingDir {
    mtime_sec: i64,
    mtime_nsec: u32,
    uid: u32,
    gid: u32,
    parent: u32,
    name_off: u32,
    mode: u16,
    name_len: u8,
    has_xattrs: u8,
}

const _: () = assert!(std::mem::size_of::<PendingDir>() == 32);

/// Compact open-addressed lookup from `(parent_idx, basename)` to `dir_idx`.
struct DirIndex {
    hasher: RandomState,
    slots: Vec<u32>, // `dir_idx + 1`, with 0 meaning empty
    len: usize,
}

impl DirIndex {
    fn new() -> Self {
        Self { hasher: RandomState::new(), slots: Vec::new(), len: 0 }
    }

    fn hash(&self, parent: u32, name: &[u8]) -> usize {
        let mut h = self.hasher.build_hasher();
        h.write_u32(parent);
        h.write(name);
        h.finish() as usize
    }

    fn get(&self, parent: u32, name: &[u8], dirs: &[PendingDir], names: &[u8]) -> Option<u32> {
        if self.slots.is_empty() {
            return None;
        }
        let mask = self.slots.len() - 1;
        let mut idx = self.hash(parent, name) & mask;
        loop {
            let slot = self.slots[idx];
            if slot == 0 {
                return None;
            }
            let dir_idx = slot - 1;
            let d = &dirs[dir_idx as usize];
            if d.parent == parent && dir_name(d, names) == name {
                return Some(dir_idx);
            }
            idx = (idx + 1) & mask;
        }
    }

    fn insert(&mut self, dir_idx: u32, dirs: &[PendingDir], names: &[u8]) {
        if self.slots.is_empty() {
            self.slots = vec![0u32; 64];
        } else if (self.len + 1) * 4 > self.slots.len() * 3 {
            self.grow(dirs, names);
        }
        let d = &dirs[dir_idx as usize];
        let mask = self.slots.len() - 1;
        let mut idx = self.hash(d.parent, dir_name(d, names)) & mask;
        while self.slots[idx] != 0 {
            idx = (idx + 1) & mask;
        }
        self.slots[idx] = dir_idx + 1;
        self.len += 1;
    }

    fn grow(&mut self, dirs: &[PendingDir], names: &[u8]) {
        let new_cap = self.slots.len() * 2;
        let mut new_slots = vec![0u32; new_cap];
        let mask = new_cap - 1;
        for &slot in &self.slots {
            if slot == 0 {
                continue;
            }
            let d = &dirs[(slot - 1) as usize];
            let mut idx = self.hash(d.parent, dir_name(d, names)) & mask;
            while new_slots[idx] != 0 {
                idx = (idx + 1) & mask;
            }
            new_slots[idx] = slot;
        }
        self.slots = new_slots;
    }

    fn resolve_path(&self, path: &[u8], dirs: &[PendingDir], names: &[u8]) -> Option<u32> {
        let mut cur = NO_PARENT;
        for part in path.split(|&b| b == b'/') {
            cur = self.get(cur, part, dirs, names)?;
        }
        Some(cur)
    }
}

/// Bounded LRU cache of open directory descriptors keyed by `dir_idx`.
struct FdCache {
    entries: Vec<(u32, OwnedFd)>,
    chain: Vec<u32>,
}

impl FdCache {
    fn new() -> Self {
        Self { entries: Vec::with_capacity(FD_CACHE_CAP), chain: Vec::new() }
    }

    fn push(&mut self, dir_idx: u32, fd: OwnedFd) {
        if let Some(pos) = self.entries.iter().position(|(id, _)| *id == dir_idx) {
            self.entries.remove(pos);
        } else if self.entries.len() == FD_CACHE_CAP {
            self.entries.remove(0);
        }
        self.entries.push((dir_idx, fd));
    }

    fn take(&mut self, dir_idx: u32) -> Option<OwnedFd> {
        let pos = self.entries.iter().position(|(id, _)| *id == dir_idx)?;
        Some(self.entries.remove(pos).1)
    }

    fn clear(&mut self) {
        self.entries.clear();
    }

    fn get_or_open<'a>(
        &'a mut self,
        into: &'a OwnedFd,
        dir_idx: u32,
        dirs: &[PendingDir],
        names: &[u8],
    ) -> Result<BorrowedFd<'a>, io::Error> {
        if dir_idx == NO_PARENT {
            return Ok(into.as_fd());
        }
        if let Some(pos) = self.entries.iter().position(|(id, _)| *id == dir_idx) {
            let entry = self.entries.remove(pos);
            self.entries.push(entry);
            return Ok(self.entries.last().expect("just pushed").1.as_fd());
        }

        // Walk ancestors until we hit a cached directory or `into`.
        self.chain.clear();
        let mut cur = dir_idx;
        let mut base_in_cache = false;
        while cur != NO_PARENT {
            if let Some(pos) = self.entries.iter().position(|(id, _)| *id == cur) {
                let entry = self.entries.remove(pos);
                self.entries.push(entry);
                base_in_cache = true;
                break;
            }
            self.chain.push(cur);
            cur = dirs[cur as usize].parent;
        }

        let mut use_into = !base_in_cache;
        for i in (0..self.chain.len()).rev() {
            let id = self.chain[i];
            let d = &dirs[id as usize];
            let cname = StackCStr::new(dir_name(d, names))
                .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
            let child = {
                let parent_fd = if use_into {
                    into.as_fd()
                } else {
                    self.entries.last().expect("base or previous component cached").1.as_fd()
                };
                open_dir_beneath(parent_fd, cname.as_c_str()).map_err(io::Error::from)?
            };
            use_into = false;
            if self.entries.len() == FD_CACHE_CAP {
                self.entries.remove(0);
            }
            self.entries.push((id, child));
        }

        Ok(self.entries.last().expect("chain was non-empty").1.as_fd())
    }
}

struct StackCStr {
    buf: [u8; MAX_NAME + 1],
    len: usize,
}

impl StackCStr {
    fn new(bytes: &[u8]) -> Option<Self> {
        if bytes.is_empty() || bytes.len() > MAX_NAME || bytes.contains(&0) {
            return None;
        }
        let mut buf = [0u8; MAX_NAME + 1];
        buf[..bytes.len()].copy_from_slice(bytes);
        Some(Self { buf, len: bytes.len() })
    }

    fn as_c_str(&self) -> &CStr {
        CStr::from_bytes_with_nul(&self.buf[..=self.len]).expect("checked no interior NUL")
    }
}

/// Unpack a workspace bundle from `input` into the existing empty directory `into`.
///
/// `max_bytes` caps total unpacked data bytes; `None` queries `into`'s filesystem free space via
/// `fstatvfs`. Writes `.applied` only after `Reader::finish` confirms the bundle is whole, all
/// deferred directory metadata is applied, and `syncfs` succeeds.
pub fn unpack(into: &OwnedFd, input: impl Read, max_bytes: Option<u64>) -> Result<Stats, UnpackError> {
    verify_empty_dir(into)?;
    let cap_bytes = match max_bytes {
        Some(n) => n,
        None => free_bytes(into)?,
    };

    let mut reader = bundle_read::Reader::new(input, cap_bytes)?;
    let (sandbox, exported_at) = marker_fields(reader.manifest())?;

    let mut dirs: Vec<PendingDir> = Vec::new();
    let mut names: Vec<u8> = Vec::new();
    let mut deferred_xattrs: DeferredXattrs = HashMap::new();
    let mut deferred_bytes = 0usize;
    let mut dir_index = DirIndex::new();
    let mut cache = FdCache::new();
    let mut copy_buf = vec![0u8; COPY_BUF_LEN];

    while let Some(entry) = reader.next()? {
        unpack_entry(
            into,
            entry,
            &mut reader,
            &mut dirs,
            &mut names,
            &mut deferred_xattrs,
            &mut deferred_bytes,
            &mut dir_index,
            &mut cache,
            &mut copy_buf,
        )?;
    }

    // Confirm the bundle is whole before finalizing directories or syncing; also frees Reader's
    // PathTable before walking directories.
    let stats = reader.finish()?;
    drop(dir_index);
    drop(copy_buf);

    // Every parent appears before its children in the bundle, so reverse order visits every child
    // strictly before its ancestors.
    for dir_idx in (0..dirs.len()).rev() {
        finalize_dir(into, dir_idx as u32, &dirs, &names, &mut deferred_xattrs, &mut cache)?;
    }
    cache.clear();

    syncfs(into).map_err(|e| plain(format!("failed to sync destination filesystem: {e}")))?;
    write_applied_marker(into, &sandbox, &exported_at)?;

    Ok(stats)
}

#[allow(clippy::too_many_arguments)]
fn unpack_entry<R: Read>(
    into: &OwnedFd,
    entry: Entry,
    reader: &mut bundle_read::Reader<R>,
    dirs: &mut Vec<PendingDir>,
    names: &mut Vec<u8>,
    deferred_xattrs: &mut DeferredXattrs,
    deferred_bytes: &mut usize,
    dir_index: &mut DirIndex,
    cache: &mut FdCache,
    copy_buf: &mut [u8],
) -> Result<(), UnpackError> {
    let (parent_path, base) = split_path(&entry.path);
    let parent_idx = match parent_path {
        None => NO_PARENT,
        Some(p) => dir_index
            .resolve_path(p, dirs, names)
            .ok_or_else(|| entry_err(&entry.path, "parent directory was not created"))?,
    };
    let name = StackCStr::new(base)
        .ok_or_else(|| entry_err(&entry.path, "invalid entry name"))?;

    match entry.kind {
        Kind::Dir => {
            let dir_fd = {
                let parent_fd = cache
                    .get_or_open(into, parent_idx, dirs, names)
                    .map_err(|e| entry_err(&entry.path, &format!("failed to open parent directory: {e}")))?;
                create_working_dir(parent_fd, name.as_c_str(), &entry.path)?
            };

            let mut deferred = Vec::new();
            for (xname, xval) in entry.xattrs {
                if is_early_dir_xattr(&xname) {
                    set_fd_xattr(&dir_fd, &xname, &xval).map_err(|e| {
                        entry_err(
                            &entry.path,
                            &format!("failed to set xattr {}: {e}", escape_bytes(&xname)),
                        )
                    })?;
                } else {
                    *deferred_bytes += xname.len() + xval.len() + XATTR_COST;
                    deferred.push((xname, xval));
                }
            }

            let pending = (dirs.len() + 1) * std::mem::size_of::<PendingDir>() + names.len() + base.len() + *deferred_bytes;
            if pending > PENDING_MAX {
                return Err(entry_err(&entry.path, "the bundle's directories and their attributes take over 128 MiB of memory"));
            }
            let dir_idx = u32::try_from(dirs.len())
                .map_err(|_| entry_err(&entry.path, "too many directories"))?;
            let name_off = u32::try_from(names.len())
                .map_err(|_| entry_err(&entry.path, "directory name table overflow"))?;
            names.extend_from_slice(base);
            let has_xattrs = u8::from(!deferred.is_empty());
            dirs.push(PendingDir {
                mtime_sec: entry.mtime.0,
                mtime_nsec: entry.mtime.1,
                uid: entry.uid,
                gid: entry.gid,
                parent: parent_idx,
                name_off,
                mode: (entry.mode & 0o7777) as u16,
                name_len: base.len() as u8,
                has_xattrs,
            });
            dir_index.insert(dir_idx, dirs, names);
            if !deferred.is_empty() {
                deferred_xattrs.insert(dir_idx, deferred);
            }
            cache.push(dir_idx, dir_fd);
        }

        Kind::File { size, data } => {
            let file_fd = {
                let parent_fd = cache
                    .get_or_open(into, parent_idx, dirs, names)
                    .map_err(|e| entry_err(&entry.path, &format!("failed to open parent directory: {e}")))?;
                retry_intr(|| {
                    fs::openat(
                        parent_fd,
                        name.as_c_str(),
                        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::from_raw_mode(0o600),
                    )
                })
                .map_err(|e| entry_err(&entry.path, &format!("failed to create file: {e}")))?
            };

            for (mut off, mut rem) in data {
                while rem > 0 {
                    let want = rem.min(copy_buf.len() as u64) as usize;
                    let n = reader.read_data(&mut copy_buf[..want])?;
                    if n == 0 {
                        return Err(entry_err(&entry.path, "unexpected end of file data"));
                    }
                    pwrite_all(&file_fd, &copy_buf[..n], off)
                        .map_err(|e| entry_err(&entry.path, &format!("failed to write file data: {e}")))?;
                    off = off
                        .checked_add(n as u64)
                        .ok_or_else(|| entry_err(&entry.path, "file offset overflow"))?;
                    rem -= n as u64;
                }
            }

            retry_intr(|| fs::ftruncate(&file_fd, size))
                .map_err(|e| entry_err(&entry.path, &format!("failed to truncate file: {e}")))?;

            let (uid, gid) = to_owner(entry.uid, entry.gid, || entry.path.clone())?;
            retry_intr(|| fs::fchown(&file_fd, Some(uid), Some(gid)))
                .map_err(|e| entry_err(&entry.path, &format!("failed to chown file: {e}")))?;

            if !entry.xattrs.is_empty() {
                // Under a restrictive umask (e.g. 0777), the newly created file has mode 0000 and
                // unprivileged fsetxattr("user.*") returns EACCES; restore 0600 before setting
                // xattrs, then apply the entry's real mode afterwards.
                retry_intr(|| fs::fchmod(&file_fd, Mode::from_raw_mode(0o600)))
                    .map_err(|e| entry_err(&entry.path, &format!("failed to chmod file: {e}")))?;
                apply_xattrs_ordered(&entry.xattrs, &entry.path, |xname, xval| {
                    set_fd_xattr(&file_fd, xname, xval)
                })?;
            }

            retry_intr(|| fs::fchmod(&file_fd, Mode::from_raw_mode(entry.mode & 0o7777)))
                .map_err(|e| entry_err(&entry.path, &format!("failed to chmod file: {e}")))?;

            let times = mtime_only(entry.mtime);
            retry_intr(|| fs::futimens(&file_fd, &times))
                .map_err(|e| entry_err(&entry.path, &format!("failed to set file mtime: {e}")))?;
        }

        Kind::Symlink(target) => {
            let target_cstr = CString::new(target)
                .map_err(|_| entry_err(&entry.path, "symlink target contains a NUL byte"))?;
            let parent_fd = cache
                .get_or_open(into, parent_idx, dirs, names)
                .map_err(|e| entry_err(&entry.path, &format!("failed to open parent directory: {e}")))?;
            fs::symlinkat(&target_cstr, parent_fd, name.as_c_str())
                .map_err(|e| entry_err(&entry.path, &format!("failed to create symlink: {e}")))?;

            let (uid, gid) = to_owner(entry.uid, entry.gid, || entry.path.clone())?;
            retry_intr(|| fs::chownat(parent_fd, name.as_c_str(), Some(uid), Some(gid), AtFlags::SYMLINK_NOFOLLOW))
                .map_err(|e| entry_err(&entry.path, &format!("failed to lchown symlink: {e}")))?;

            if !entry.xattrs.is_empty() {
                let proc_path = proc_fd_child(parent_fd, base)
                    .map_err(|e| entry_err(&entry.path, &format!("invalid symlink proc path: {e}")))?;
                for (xname, xval) in &entry.xattrs {
                    set_path_xattr_nofollow(&proc_path, xname, xval).map_err(|e| {
                        entry_err(
                            &entry.path,
                            &format!("failed to set xattr {}: {e}", escape_bytes(xname)),
                        )
                    })?;
                }
            }

            let times = mtime_only(entry.mtime);
            retry_intr(|| fs::utimensat(parent_fd, name.as_c_str(), &times, AtFlags::SYMLINK_NOFOLLOW))
                .map_err(|e| entry_err(&entry.path, &format!("failed to set symlink mtime: {e}")))?;
        }

        Kind::Hardlink(target) => {
            let (target_parent_path, target_base) = split_path(&target);
            let target_parent_idx = match target_parent_path {
                None => NO_PARENT,
                Some(p) => dir_index
                    .resolve_path(p, dirs, names)
                    .ok_or_else(|| entry_err(&entry.path, "hard link target parent was not created"))?,
            };
            let target_name = StackCStr::new(target_base)
                .ok_or_else(|| entry_err(&entry.path, "invalid hard link target name"))?;

            if target_parent_idx == parent_idx {
                let parent_fd = cache
                    .get_or_open(into, parent_idx, dirs, names)
                    .map_err(|e| entry_err(&entry.path, &format!("failed to open parent directory: {e}")))?;
                fs::linkat(parent_fd, target_name.as_c_str(), parent_fd, name.as_c_str(), AtFlags::empty())
                    .map_err(|e| entry_err(&entry.path, &format!("failed to create hard link: {e}")))?;
            } else {
                let target_parent_fd = cache
                    .get_or_open(into, target_parent_idx, dirs, names)
                    .map_err(|e| entry_err(&entry.path, &format!("failed to open hard link target parent: {e}")))?
                    .try_clone_to_owned()
                    .map_err(|e| entry_err(&entry.path, &format!("failed to clone target parent fd: {e}")))?;
                let dest_parent_fd = cache
                    .get_or_open(into, parent_idx, dirs, names)
                    .map_err(|e| entry_err(&entry.path, &format!("failed to open parent directory: {e}")))?;
                fs::linkat(&target_parent_fd, target_name.as_c_str(), dest_parent_fd, name.as_c_str(), AtFlags::empty())
                    .map_err(|e| entry_err(&entry.path, &format!("failed to create hard link: {e}")))?;
            }
        }

        Kind::Fifo => {
            let parent_fd = cache
                .get_or_open(into, parent_idx, dirs, names)
                .map_err(|e| entry_err(&entry.path, &format!("failed to open parent directory: {e}")))?;
            fs::mknodat(parent_fd, name.as_c_str(), FileType::Fifo, Mode::from_raw_mode(0o600), 0)
                .map_err(|e| entry_err(&entry.path, &format!("failed to create fifo: {e}")))?;
            finish_special(parent_fd, name.as_c_str(), base, &entry)?;
        }

        Kind::Whiteout => {
            let parent_fd = cache
                .get_or_open(into, parent_idx, dirs, names)
                .map_err(|e| entry_err(&entry.path, &format!("failed to open parent directory: {e}")))?;
            fs::mknodat(
                parent_fd,
                name.as_c_str(),
                FileType::CharacterDevice,
                Mode::from_raw_mode(0o600),
                fs::makedev(0, 0),
            )
            .map_err(|e| entry_err(&entry.path, &format!("failed to create whiteout: {e}")))?;
            finish_special(parent_fd, name.as_c_str(), base, &entry)?;
        }
    }

    Ok(())
}

/// Apply owner, xattrs, mode, and mtime to a newly created FIFO or whiteout without opening it
/// for I/O (which would block on a FIFO or return ENXIO on a 0:0 character device).
fn finish_special(parent_fd: BorrowedFd<'_>, name: &CStr, base: &[u8], entry: &Entry) -> Result<(), UnpackError> {
    let (uid, gid) = to_owner(entry.uid, entry.gid, || entry.path.clone())?;
    retry_intr(|| fs::chownat(parent_fd, name, Some(uid), Some(gid), AtFlags::SYMLINK_NOFOLLOW))
        .map_err(|e| entry_err(&entry.path, &format!("failed to chown entry: {e}")))?;

    let path_fd = retry_intr(|| fs::openat(parent_fd, name, OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty()))
        .map_err(|e| entry_err(&entry.path, &format!("failed to open entry path descriptor: {e}")))?;

    if !entry.xattrs.is_empty() {
        chmod_proc_fd(&path_fd, 0o600)
            .map_err(|e| entry_err(&entry.path, &format!("failed to chmod entry: {e}")))?;
        let proc_path = proc_fd_child(parent_fd, base)
            .map_err(|e| entry_err(&entry.path, &format!("invalid entry proc path: {e}")))?;
        apply_xattrs_ordered(&entry.xattrs, &entry.path, |xname, xval| {
            set_path_xattr_nofollow(&proc_path, xname, xval)
        })?;
    }

    chmod_proc_fd(&path_fd, entry.mode & 0o7777)
        .map_err(|e| entry_err(&entry.path, &format!("failed to chmod entry: {e}")))?;

    let times = mtime_only(entry.mtime);
    retry_intr(|| fs::utimensat(parent_fd, name, &times, AtFlags::SYMLINK_NOFOLLOW))
        .map_err(|e| entry_err(&entry.path, &format!("failed to set entry mtime: {e}")))?;

    Ok(())
}

/// Create a directory and ensure it has working mode `0o700` regardless of the process umask.
fn create_working_dir(parent_fd: BorrowedFd<'_>, name: &CStr, err_path: &[u8]) -> Result<OwnedFd, UnpackError> {
    fs::mkdirat(parent_fd, name, Mode::from_raw_mode(0o700))
        .map_err(|e| entry_err(err_path, &format!("failed to create directory: {e}")))?;

    match open_dir_beneath(parent_fd, name) {
        Ok(dir_fd) => {
            retry_intr(|| fs::fchmod(&dir_fd, Mode::from_raw_mode(0o700)))
                .map_err(|e| entry_err(err_path, &format!("failed to set working directory mode: {e}")))?;
            Ok(dir_fd)
        }
        Err(Errno::ACCESS) => {
            // A umask masking 0400/0100 leaves the new directory unreadable; raise it to 0700
            // through an O_PATH|O_DIRECTORY|O_NOFOLLOW descriptor without following symlinks.
            let path_fd = retry_intr(|| {
                fs::openat(
                    parent_fd,
                    name,
                    OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
            })
            .map_err(|e| entry_err(err_path, &format!("failed to open new directory path: {e}")))?;
            chmod_proc_fd(&path_fd, 0o700)
                .map_err(|e| entry_err(err_path, &format!("failed to set working directory mode: {e}")))?;
            drop(path_fd);
            open_dir_beneath(parent_fd, name)
                .map_err(|e| entry_err(err_path, &format!("failed to open new directory: {e}")))
        }
        Err(e) => Err(entry_err(err_path, &format!("failed to open new directory: {e}"))),
    }
}

fn finalize_dir(
    into: &OwnedFd,
    dir_idx: u32,
    dirs: &[PendingDir],
    names: &[u8],
    deferred_xattrs: &mut DeferredXattrs,
    cache: &mut FdCache,
) -> Result<(), UnpackError> {
    let d = dirs[dir_idx as usize];
    let dir_fd = match cache.take(dir_idx) {
        Some(fd) => fd,
        None => {
            let cname = StackCStr::new(dir_name(&d, names))
                .ok_or_else(|| entry_err(&rebuild_path(dir_idx, dirs, names), "invalid directory name"))?;
            let parent_fd = cache
                .get_or_open(into, d.parent, dirs, names)
                .map_err(|e| entry_err(&rebuild_path(dir_idx, dirs, names), &format!("failed to open parent directory: {e}")))?;
            open_dir_beneath(parent_fd, cname.as_c_str())
                .map_err(|e| entry_err(&rebuild_path(dir_idx, dirs, names), &format!("failed to reopen directory: {e}")))?
        }
    };

    let (uid, gid) = to_owner(d.uid, d.gid, || rebuild_path(dir_idx, dirs, names))?;
    retry_intr(|| fs::fchown(&dir_fd, Some(uid), Some(gid)))
        .map_err(|e| entry_err(&rebuild_path(dir_idx, dirs, names), &format!("failed to chown directory: {e}")))?;

    if d.has_xattrs != 0 {
        if let Some(xattrs) = deferred_xattrs.remove(&dir_idx) {
            let path = rebuild_path(dir_idx, dirs, names);
            apply_xattrs_ordered(&xattrs, &path, |xname, xval| set_fd_xattr(&dir_fd, xname, xval))?;
        }
    }

    retry_intr(|| fs::fchmod(&dir_fd, Mode::from_raw_mode(u32::from(d.mode))))
        .map_err(|e| entry_err(&rebuild_path(dir_idx, dirs, names), &format!("failed to chmod directory: {e}")))?;

    let times = mtime_only((d.mtime_sec, d.mtime_nsec));
    retry_intr(|| fs::futimens(&dir_fd, &times))
        .map_err(|e| entry_err(&rebuild_path(dir_idx, dirs, names), &format!("failed to set directory mtime: {e}")))?;

    Ok(())
}

/// Apply `system.posix_acl_access` last among xattrs because setting it updates mode bits and could
/// remove owner write permission before `user.*` xattrs are written.
fn apply_xattrs_ordered(
    xattrs: &[(Vec<u8>, Vec<u8>)],
    path: &[u8],
    mut set: impl FnMut(&[u8], &[u8]) -> io::Result<()>,
) -> Result<(), UnpackError> {
    for (xname, xval) in xattrs.iter().filter(|(n, _)| n.as_slice() != b"system.posix_acl_access") {
        set(xname, xval).map_err(|e| {
            entry_err(path, &format!("failed to set xattr {}: {e}", escape_bytes(xname)))
        })?;
    }
    for (xname, xval) in xattrs.iter().filter(|(n, _)| n.as_slice() == b"system.posix_acl_access") {
        set(xname, xval).map_err(|e| {
            entry_err(path, &format!("failed to set xattr {}: {e}", escape_bytes(xname)))
        })?;
    }
    Ok(())
}

fn is_early_dir_xattr(name: &[u8]) -> bool {
    name.starts_with(b"user.") || name.starts_with(b"trusted.")
}

fn verify_empty_dir(into: &OwnedFd) -> Result<(), UnpackError> {
    let st = fs::fstat(into)
        .map_err(|e| plain(format!("failed to stat destination directory: {e}")))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
        return Err(plain("destination is not a directory"));
    }
    // Open a separate handle via "." so reading entries does not disturb `into`'s directory offset.
    let dup = retry_intr(|| {
        fs::openat(into, c".", OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty())
    })
    .map_err(|e| plain(format!("failed to open destination directory for reading: {e}")))?;
    let mut dir = Dir::new(dup)
        .map_err(|e| plain(format!("failed to read destination directory: {e}")))?;
    for entry in dir.by_ref() {
        let entry = entry
            .map_err(|e| plain(format!("failed to read destination directory: {e}")))?;
        let name = entry.file_name().to_bytes();
        if name != b"." && name != b".." {
            return Err(plain(format!(
                "destination directory is not empty: found {}",
                escape_bytes(name)
            )));
        }
    }
    Ok(())
}

fn free_bytes(into: &OwnedFd) -> Result<u64, UnpackError> {
    let st = fs::fstatvfs(into)
        .map_err(|e| plain(format!("failed to query destination free space: {e}")))?;
    let unit = if st.f_frsize != 0 { st.f_frsize } else { st.f_bsize };
    Ok(st.f_bavail.saturating_mul(unit))
}

fn marker_fields(manifest: &serde_json::Value) -> Result<(String, String), UnpackError> {
    let recorded = manifest
        .get("recorded")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| entry_err(b"manifest.json", "missing recorded object"))?;
    let sandbox = recorded
        .get("sandbox")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| entry_err(b"manifest.json", "missing recorded.sandbox string"))?
        .to_owned();
    let exported_at = recorded
        .get("exported_at")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| entry_err(b"manifest.json", "missing recorded.exported_at string"))?
        .to_owned();
    Ok((sandbox, exported_at))
}

fn write_applied_marker(into: &OwnedFd, sandbox: &str, exported_at: &str) -> Result<(), UnpackError> {
    let bytes = serde_json::to_vec(&AppliedMarker { sandbox, exported_at })
        .map_err(|e| entry_err(b".applied", &format!("failed to serialize marker: {e}")))?;

    let tmp_fd = retry_intr(|| {
        fs::openat(
            into,
            c".applied.tmp",
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
    })
    .map_err(|e| entry_err(b".applied.tmp", &format!("failed to create marker temp file: {e}")))?;

    let write_res: io::Result<()> = (|| {
        retry_intr(|| fs::fchmod(&tmp_fd, Mode::from_raw_mode(0o600)))?;
        let mut file = File::from(tmp_fd);
        file.write_all(&bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::unlinkat(into, c".applied.tmp", AtFlags::empty());
        return Err(entry_err(b".applied.tmp", &format!("failed to write marker: {e}")));
    }

    if let Err(e) = fs::renameat(into, c".applied.tmp", into, c".applied") {
        let _ = fs::unlinkat(into, c".applied.tmp", AtFlags::empty());
        return Err(entry_err(b".applied", &format!("failed to rename marker into place: {e}")));
    }

    retry_intr(|| fs::fsync(into))
        .map_err(|e| entry_err(b".applied", &format!("failed to fsync destination directory: {e}")))?;
    Ok(())
}

fn open_dir_beneath(parent: BorrowedFd<'_>, name: &CStr) -> Result<OwnedFd, Errno> {
    retry_intr(|| {
        fs::openat(
            parent,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
    })
}

fn split_path(path: &[u8]) -> (Option<&[u8]>, &[u8]) {
    match path.iter().rposition(|&b| b == b'/') {
        Some(slash) => (Some(&path[..slash]), &path[slash + 1..]),
        None => (None, path),
    }
}

fn dir_name<'a>(d: &PendingDir, names: &'a [u8]) -> &'a [u8] {
    let start = d.name_off as usize;
    &names[start..start + usize::from(d.name_len)]
}

fn rebuild_path(mut dir_idx: u32, dirs: &[PendingDir], names: &[u8]) -> Vec<u8> {
    let mut parts = Vec::new();
    while dir_idx != NO_PARENT {
        let d = &dirs[dir_idx as usize];
        parts.push(dir_name(d, names));
        dir_idx = d.parent;
    }
    let total: usize = parts.iter().map(|p| p.len()).sum::<usize>() + parts.len().saturating_sub(1);
    let mut out = Vec::with_capacity(total);
    for (i, part) in parts.iter().rev().enumerate() {
        if i > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(part);
    }
    out
}

fn to_owner(uid: u32, gid: u32, err_path: impl FnOnce() -> Vec<u8>) -> Result<(Uid, Gid), UnpackError> {
    // POSIX treats (uid_t)-1 / (gid_t)-1 as "leave unchanged"; refuse them instead of silently
    // skipping ownership restoration.
    if uid == u32::MAX {
        return Err(entry_err(&err_path(), "invalid uid"));
    }
    if gid == u32::MAX {
        return Err(entry_err(&err_path(), "invalid gid"));
    }
    Ok((Uid::from_raw(uid), Gid::from_raw(gid)))
}

fn mtime_only((sec, nsec): (i64, u32)) -> Timestamps {
    Timestamps {
        last_access: Timespec { tv_sec: 0, tv_nsec: UTIME_OMIT },
        last_modification: Timespec { tv_sec: sec, tv_nsec: i64::from(nsec) },
    }
}

fn retry_intr<T>(mut f: impl FnMut() -> Result<T, Errno>) -> Result<T, Errno> {
    loop {
        match f() {
            Err(Errno::INTR) => continue,
            res => return res,
        }
    }
}

fn pwrite_all(fd: &OwnedFd, mut buf: &[u8], mut off: u64) -> io::Result<()> {
    while !buf.is_empty() {
        let n = retry_intr(|| rustix::io::pwrite(fd, buf, off))?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "pwrite wrote zero bytes"));
        }
        buf = &buf[n..];
        off = off.checked_add(n as u64).ok_or(Errno::FBIG)?;
    }
    Ok(())
}

fn syncfs(fd: &OwnedFd) -> io::Result<()> {
    retry_intr(|| fs::syncfs(fd)).map_err(Into::into)
}

fn set_fd_xattr(fd: &OwnedFd, name: &[u8], value: &[u8]) -> io::Result<()> {
    fs::fsetxattr(fd, name, value, XattrFlags::empty()).map_err(Into::into)
}

fn set_path_xattr_nofollow(path: &CStr, name: &[u8], value: &[u8]) -> io::Result<()> {
    fs::lsetxattr(path, name, value, XattrFlags::empty()).map_err(Into::into)
}

fn proc_fd_child(parent_fd: BorrowedFd<'_>, name: &[u8]) -> io::Result<CString> {
    let mut path = format!("/proc/self/fd/{}/", parent_fd.as_raw_fd()).into_bytes();
    path.extend_from_slice(name);
    CString::new(path).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))
}

fn chmod_proc_fd(fd: &OwnedFd, mode: u32) -> io::Result<()> {
    let path = format!("/proc/self/fd/{}", fd.as_raw_fd());
    fs::chmod(path, Mode::from_raw_mode(mode & 0o7777)).map_err(Into::into)
}

fn plain(msg: impl Into<String>) -> UnpackError {
    UnpackError(msg.into())
}

fn entry_err(path: &[u8], reason: &str) -> UnpackError {
    UnpackError(format!("entry {}: {reason}", escape_bytes(path)))
}

fn escape_bytes(bytes: &[u8]) -> String {
    let truncated = bytes.len() > DISPLAY_NAME_LIMIT;
    let slice = if truncated { &bytes[..DISPLAY_NAME_LIMIT] } else { bytes };
    let mut out = String::with_capacity(slice.len() + 2);
    out.push('"');
    for &b in slice {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'"' => out.push_str("\\\""),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7e => out.push(b as char),
            _ => {
                use fmt::Write as _;
                let _ = write!(out, "\\x{b:02X}");
            }
        }
    }
    if truncated {
        out.push_str("...");
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle_write::Writer;
    use std::ffi::OsStr;
    use std::io::Cursor;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    const MANIFEST: &[u8] = br#"{"format":1,"recorded":{"sandbox":"sw-test-1","exported_at":"2026-12-22T21:00:00Z"},"labels":{}}"#;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!("hostside-unpack-{tag}-{}-{n}", std::process::id()));
            std::fs::create_dir(&p).unwrap();
            Self(p)
        }

        fn open_fd(&self) -> OwnedFd {
            fs::openat(
                fs::CWD,
                &self.0,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .unwrap()
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            restore_removable(&self.0);
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn restore_removable(dir: &Path) {
        let _ = fs::chmod(dir, Mode::from_raw_mode(0o700));
        if let Ok(rd) = std::fs::read_dir(dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if let Ok(meta) = std::fs::symlink_metadata(&p) {
                    if meta.is_dir() {
                        restore_removable(&p);
                    }
                }
            }
        }
    }

    fn me() -> (u32, u32) {
        (rustix::process::getuid().as_raw(), rustix::process::getgid().as_raw())
    }

    fn mk_entry(path: &[u8], kind: Kind, mode: u32, uid: u32, gid: u32) -> Entry {
        Entry { path: path.to_vec(), kind, mode, uid, gid, mtime: (1_700_000_000, 123_456_789), xattrs: vec![] }
    }

    fn build_bundle(manifest: &[u8], items: &[(Entry, Vec<u8>)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut w = Writer::new(&mut out, manifest).unwrap();
        for (e, data) in items {
            w.append(e, &mut Cursor::new(data)).unwrap();
        }
        w.finish().unwrap();
        out
    }

    fn lgetxattr(path: &Path, name: &[u8]) -> io::Result<Vec<u8>> {
        let mut buf = vec![0u8; 64 * 1024];
        let got = rustix::fs::lgetxattr(path, name, &mut buf[..])?;
        buf.truncate(got);
        Ok(buf)
    }

    #[test]
    fn tree_of_every_unprivileged_kind_checked_back() {
        let (uid, gid) = me();
        let mut file_a = mk_entry(b"root/a", Kind::File { size: 5, data: vec![(0, 5)] }, 0o640, uid, gid);
        file_a.mtime = (1_700_000_010, 500_000_000);
        file_a.xattrs = vec![
            (b"user.plain".to_vec(), b"hello\n\0world".to_vec()),
            (b"user.empty".to_vec(), vec![]),
            (b"user.50%=half".to_vec(), b"ok".to_vec()),
        ];

        // Sparse file: 4 MiB logical size with two 4 KiB data segments separated by a large hole
        // and ending in a hole.
        const FOUR_MIB: u64 = 4 << 20;
        let mut sparse = mk_entry(
            b"work/sparse.bin",
            Kind::File { size: FOUR_MIB, data: vec![(0, 4096), (2 << 20, 4096)] },
            0o600,
            uid,
            gid,
        );
        sparse.mtime = (1_600_000_000, 999_999_999);
        let mut sparse_data = vec![b'A'; 4096];
        sparse_data.extend_from_slice(&vec![b'Z'; 4096]);

        let mut dir_sub = mk_entry(b"root/sub", Kind::Dir, 0o500, uid, gid);
        dir_sub.mtime = (1_650_000_000, 111_222_333);
        dir_sub.xattrs = vec![(b"user.dirattr".to_vec(), b"kept".to_vec())];

        let mut link = mk_entry(b"root/sub/sym", Kind::Symlink(b"../a".to_vec()), 0o777, uid, gid);
        link.mtime = (1_660_000_000, 222_333_444);

        let mut fifo = mk_entry(b"work/pipe", Kind::Fifo, 0o640, uid, gid);
        fifo.mtime = (1_670_000_000, 333_444_555);

        let mut non_utf8 = mk_entry(b"work/odd\xffname", Kind::File { size: 0, data: vec![] }, 0o444, uid, gid);
        non_utf8.mtime = (-1, 500_000_000);

        let items = vec![
            (mk_entry(b"root", Kind::Dir, 0o755, uid, gid), vec![]),
            (file_a, b"hello".to_vec()),
            (dir_sub, vec![]),
            // Child inside a 0500 directory: must succeed because dir modes apply deepest-first.
            (mk_entry(b"root/sub/hard", Kind::Hardlink(b"root/a".to_vec()), 0o640, uid, gid), vec![]),
            (link, vec![]),
            (mk_entry(b"work", Kind::Dir, 0o755, uid, gid), vec![]),
            (sparse, sparse_data),
            (fifo, vec![]),
            (non_utf8, vec![]),
        ];

        let bundle = build_bundle(MANIFEST, &items);
        let tmp = TempDir::new("every-kind");
        let into = tmp.open_fd();

        let stats = unpack(&into, Cursor::new(&bundle), None).unwrap();
        assert_eq!(stats.entries, items.len() as u64);
        assert_eq!(stats.unpacked_bytes, 5 + 8192);

        // .applied marker exists, .applied.tmp does not.
        assert!(!tmp.path().join(".applied.tmp").exists());
        let marker: serde_json::Value =
            serde_json::from_slice(&std::fs::read(tmp.path().join(".applied")).unwrap()).unwrap();
        assert_eq!(
            marker,
            serde_json::json!({"sandbox": "sw-test-1", "exported_at": "2026-12-22T21:00:00Z"})
        );

        // Regular file: contents, mode, owner, mtime, xattrs.
        let p_a = tmp.path().join("root/a");
        assert_eq!(std::fs::read(&p_a).unwrap(), b"hello");
        let m_a = std::fs::symlink_metadata(&p_a).unwrap();
        assert_eq!(m_a.mode() & 0o7777, 0o640);
        assert_eq!((m_a.uid(), m_a.gid()), (uid, gid));
        assert_eq!((m_a.mtime(), m_a.mtime_nsec()), (1_700_000_010, 500_000_000));
        assert_eq!(lgetxattr(&p_a, b"user.plain").unwrap(), b"hello\n\0world");
        assert_eq!(lgetxattr(&p_a, b"user.empty").unwrap(), b"");
        assert_eq!(lgetxattr(&p_a, b"user.50%=half").unwrap(), b"ok");

        // 0500 directory: mode, mtime, xattr, and its children exist.
        let p_sub = tmp.path().join("root/sub");
        let m_sub = std::fs::symlink_metadata(&p_sub).unwrap();
        assert_eq!(m_sub.mode() & 0o7777, 0o500);
        assert_eq!((m_sub.mtime(), m_sub.mtime_nsec()), (1_650_000_000, 111_222_333));
        assert_eq!(lgetxattr(&p_sub, b"user.dirattr").unwrap(), b"kept");

        // Hard link shares the exact inode with root/a.
        let m_hard = std::fs::symlink_metadata(p_sub.join("hard")).unwrap();
        assert_eq!(m_hard.ino(), m_a.ino());
        assert_eq!(m_hard.nlink(), 2);

        // Symlink: target and mtime (not following target).
        let p_sym = p_sub.join("sym");
        assert_eq!(std::fs::read_link(&p_sym).unwrap().as_os_str().as_bytes(), b"../a");
        let m_sym = std::fs::symlink_metadata(&p_sym).unwrap();
        assert_eq!((m_sym.mtime(), m_sym.mtime_nsec()), (1_660_000_000, 222_333_444));

        // Sparse file: logical size, contents, holes kept (st_blocks far below 4 MiB / 512 = 8192).
        let p_sparse = tmp.path().join("work/sparse.bin");
        let f_sparse = File::open(&p_sparse).unwrap();
        let m_sparse = f_sparse.metadata().unwrap();
        assert_eq!(m_sparse.len(), FOUR_MIB);
        assert_eq!(m_sparse.mode() & 0o7777, 0o600);
        assert_eq!((m_sparse.mtime(), m_sparse.mtime_nsec()), (1_600_000_000, 999_999_999));
        assert!(
            m_sparse.blocks() < 256,
            "sparse file allocated {} 512B blocks; holes were not preserved",
            m_sparse.blocks()
        );
        let mut buf = [0u8; 4096];
        f_sparse.read_exact_at(&mut buf, 0).unwrap();
        assert!(buf.iter().all(|&b| b == b'A'));
        f_sparse.read_exact_at(&mut buf, 1 << 20).unwrap();
        assert!(buf.iter().all(|&b| b == 0));
        f_sparse.read_exact_at(&mut buf, 2 << 20).unwrap();
        assert!(buf.iter().all(|&b| b == b'Z'));
        f_sparse.read_exact_at(&mut buf, (4 << 20) - 4096).unwrap();
        assert!(buf.iter().all(|&b| b == 0));

        // FIFO: type, mode, mtime.
        let m_fifo = std::fs::symlink_metadata(tmp.path().join("work/pipe")).unwrap();
        assert!(m_fifo.file_type().is_fifo());
        assert_eq!(m_fifo.mode() & 0o7777, 0o640);
        assert_eq!((m_fifo.mtime(), m_fifo.mtime_nsec()), (1_670_000_000, 333_444_555));

        // Non-UTF-8 filename and negative pre-1970 mtime.
        let p_odd = tmp.path().join("work").join(OsStr::from_bytes(b"odd\xffname"));
        let m_odd = std::fs::symlink_metadata(&p_odd).unwrap();
        assert_eq!(m_odd.mode() & 0o7777, 0o444);
        assert_eq!((m_odd.mtime(), m_odd.mtime_nsec()), (-1, 500_000_000));
    }

    #[test]
    fn directory_of_mode_zero_with_children_and_nested_mode_zero() {
        let (uid, gid) = me();
        let items = vec![
            (mk_entry(b"root", Kind::Dir, 0o755, uid, gid), vec![]),
            (mk_entry(b"root/locked", Kind::Dir, 0o000, uid, gid), vec![]),
            (mk_entry(b"root/locked/inner", Kind::Dir, 0o000, uid, gid), vec![]),
            (mk_entry(b"root/locked/inner/f", Kind::File { size: 3, data: vec![(0, 3)] }, 0o000, uid, gid), b"xyz".to_vec()),
        ];
        let bundle = build_bundle(MANIFEST, &items);
        let tmp = TempDir::new("mode-zero");
        let into = tmp.open_fd();

        unpack(&into, Cursor::new(&bundle), None).unwrap();
        assert!(tmp.path().join(".applied").exists());

        let m_locked = std::fs::symlink_metadata(tmp.path().join("root/locked")).unwrap();
        assert_eq!(m_locked.mode() & 0o7777, 0o000);

        // Temporarily lift modes to verify the children were created and locked too.
        fs::chmod(tmp.path().join("root/locked"), Mode::from_raw_mode(0o700)).unwrap();
        let m_inner = std::fs::symlink_metadata(tmp.path().join("root/locked/inner")).unwrap();
        assert_eq!(m_inner.mode() & 0o7777, 0o000);
        fs::chmod(tmp.path().join("root/locked/inner"), Mode::from_raw_mode(0o700)).unwrap();
        let p_f = tmp.path().join("root/locked/inner/f");
        assert_eq!(std::fs::symlink_metadata(&p_f).unwrap().mode() & 0o7777, 0o000);
        fs::chmod(&p_f, Mode::from_raw_mode(0o600)).unwrap();
        assert_eq!(std::fs::read(&p_f).unwrap(), b"xyz");
    }

    #[test]
    fn refuses_non_empty_destination() {
        let (uid, gid) = me();
        let bundle = build_bundle(MANIFEST, &[(mk_entry(b"root", Kind::Dir, 0o755, uid, gid), vec![])]);
        let tmp = TempDir::new("non-empty");
        std::fs::write(tmp.path().join("existing"), b"nope").unwrap();
        let into = tmp.open_fd();

        let err = unpack(&into, Cursor::new(&bundle), None).unwrap_err();
        assert!(err.message().contains("not empty"), "unexpected error: {err}");
        assert!(!tmp.path().join(".applied").exists());
        assert!(!tmp.path().join("root").exists());
    }

    #[test]
    fn cut_short_wrong_digest_and_too_many_bytes_leave_no_marker() {
        let (uid, gid) = me();
        let payload = vec![b'q'; 64 * 1024];
        let bundle = build_bundle(
            MANIFEST,
            &[
                (mk_entry(b"work", Kind::Dir, 0o755, uid, gid), vec![]),
                (mk_entry(b"work/data", Kind::File { size: payload.len() as u64, data: vec![(0, payload.len() as u64)] }, 0o644, uid, gid), payload),
            ],
        );

        // 1. Cut short.
        let tmp_short = TempDir::new("cut-short");
        let into = tmp_short.open_fd();
        let cut = &bundle[..bundle.len() / 2];
        assert!(unpack(&into, Cursor::new(cut), None).is_err());
        assert!(!tmp_short.path().join(".applied").exists());

        // 2. Wrong digest in end.json.
        let mut tar_bytes = Vec::new();
        flate2::read::GzDecoder::new(&bundle[..]).read_to_end(&mut tar_bytes).unwrap();
        let bad_digest = b"0".repeat(64);
        let needle = br#""sha256":""#;
        let pos = tar_bytes.windows(needle.len()).position(|w| w == needle).unwrap() + needle.len();
        tar_bytes[pos..pos + 64].copy_from_slice(&bad_digest);
        let mut bad_gz = Vec::new();
        {
            let mut enc = flate2::write::GzEncoder::new(&mut bad_gz, flate2::Compression::default());
            enc.write_all(&tar_bytes).unwrap();
            enc.finish().unwrap();
        }
        let tmp_digest = TempDir::new("bad-digest");
        let into = tmp_digest.open_fd();
        let err = unpack(&into, Cursor::new(&bad_gz), None).unwrap_err();
        assert!(err.message().contains("digest"), "unexpected error: {err}");
        assert!(!tmp_digest.path().join(".applied").exists());

        // 3. Too many bytes (over max_bytes).
        let tmp_cap = TempDir::new("too-many-bytes");
        let into = tmp_cap.open_fd();
        let err = unpack(&into, Cursor::new(&bundle), Some(1024)).unwrap_err();
        assert!(err.message().contains("no room"), "unexpected error: {err}");
        assert!(!tmp_cap.path().join(".applied").exists());
    }

    /// What `inner` has, at most `most` bytes at a time.
    struct Pieces<R> {
        inner: R,
        most: usize,
    }

    impl<R: Read> Read for Pieces<R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = buf.len().min(self.most);
            self.inner.read(&mut buf[..n])
        }
    }

    /// The host reads a bundle's manifest and no further, so only the unpack sees this damage.
    #[test]
    fn a_stream_damaged_behind_the_manifest_is_refused_and_leaves_no_marker() {
        let (uid, gid) = me();
        let mut state = 1u32;
        let mut next = || {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (state >> 16) as u8
        };
        // One that compresses and one that does not: coded blocks, and stored ones.
        let text: Vec<u8> = (0..6_000).map(|_| b'a' + next() % 16).collect();
        let noise: Vec<u8> = (0..12_000).map(|_| next()).collect();
        let file = |path: &[u8], data: Vec<u8>| {
            let size = data.len() as u64;
            (mk_entry(path, Kind::File { size, data: vec![(0, size)] }, 0o644, uid, gid), data)
        };
        let good = build_bundle(
            MANIFEST,
            &[
                (mk_entry(b"work", Kind::Dir, 0o755, uid, gid), vec![]),
                file(b"work/text", text),
                file(b"work/noise", noise),
            ],
        );
        let in_pieces = |bytes: &[u8], most| {
            let tmp = TempDir::new("damaged");
            let said = unpack(&tmp.open_fd(), Pieces { inner: bytes, most }, None);
            (said, tmp.path().join(".applied").exists())
        };
        for most in [1, 7, usize::MAX] {
            let (said, marked) = in_pieces(&good, most);
            assert!(said.is_ok() && marked, "the whole bundle, {most} at a time: {said:?}");
        }

        // The first byte the manifest can do without.
        let reads = |bytes: &[u8]| bundle_read::Reader::new(Pieces { inner: bytes, most: 1 }, u64::MAX).is_ok();
        let behind = (0..good.len()).find(|&n| reads(&good[..n])).expect("a manifest");
        // The gzip trailer, the CRC and the size, is the last 8 bytes.
        let end = good.len() - 8;
        assert!(behind + 10_000 < end, "{behind} of {end}");

        let step = (end - behind) / 40;
        let near = (0..8).flat_map(|i| [behind + i, end - 1 - i]);
        for at in near.chain((behind..end).step_by(step)) {
            for (how, len) in [("turned", 1), ("zeroed", 64)] {
                let mut bad = good.clone();
                let hit = &mut bad[at..(at + len).min(end)];
                if how == "turned" {
                    hit[0] ^= 0xff;
                } else {
                    hit.fill(0);
                }
                if bad == good {
                    continue;
                }
                assert!(reads(&bad), "{how} at {at}: the manifest was hit");
                for most in [1, 7, usize::MAX] {
                    let (said, marked) = in_pieces(&bad, most);
                    assert!(said.is_err(), "{how} at {at} of {end}, {most} at a time: taken");
                    assert!(!marked, "{how} at {at} of {end}, {most} at a time: marked");
                }
            }
        }
    }

    #[test]
    fn refuses_entry_below_symlink() {
        let (uid, gid) = me();
        let items = vec![
            (mk_entry(b"root", Kind::Dir, 0o755, uid, gid), vec![]),
            (mk_entry(b"root/esc", Kind::Symlink(b"/tmp".to_vec()), 0o777, uid, gid), vec![]),
            (mk_entry(b"root/esc/pwn", Kind::File { size: 1, data: vec![(0, 1)] }, 0o644, uid, gid), b"!".to_vec()),
        ];
        let bundle = build_bundle(MANIFEST, &items);
        let tmp = TempDir::new("below-symlink");
        let into = tmp.open_fd();

        let err = unpack(&into, Cursor::new(&bundle), None).unwrap_err();
        assert!(err.message().contains("root/esc/pwn"), "unexpected error: {err}");
        assert!(!tmp.path().join(".applied").exists());
    }

    #[test]
    fn deep_tree_exceeding_fd_cache_and_deferred_default_acl() {
        let (uid, gid) = me();
        let mut items = Vec::new();
        let mut cur = b"work".to_vec();

        // Give `work` a default POSIX ACL; children created inside must NOT inherit it because
        // `system.posix_acl_default` is deferred until after children are created.
        let mut default_acl = Vec::new();
        default_acl.extend_from_slice(&2u32.to_le_bytes()); // POSIX_ACL_XATTR_VERSION
        for (tag, perm, id) in [
            (0x01u16, 7u16, u32::MAX), // user::rwx
            (0x02u16, 5u16, uid),      // user:<uid>:r-x
            (0x04u16, 5u16, u32::MAX), // group::r-x
            (0x10u16, 7u16, u32::MAX), // mask::rwx
            (0x20u16, 0u16, u32::MAX), // other::---
        ] {
            default_acl.extend_from_slice(&tag.to_le_bytes());
            default_acl.extend_from_slice(&perm.to_le_bytes());
            default_acl.extend_from_slice(&id.to_le_bytes());
        }
        let mut work_dir = mk_entry(&cur, Kind::Dir, 0o750, uid, gid);
        work_dir.xattrs.push((b"system.posix_acl_default".to_vec(), default_acl.clone()));
        items.push((work_dir, vec![]));

        // 80 nested directories (> FD_CACHE_CAP = 64) to exercise cache eviction and reopening.
        for i in 0..80 {
            cur.extend_from_slice(format!("/d{i}").as_bytes());
            items.push((mk_entry(&cur, Kind::Dir, 0o500, uid, gid), vec![]));
        }
        let mut leaf = cur.clone();
        leaf.extend_from_slice(b"/leaf");
        items.push((mk_entry(&leaf, Kind::File { size: 4, data: vec![(0, 4)] }, 0o600, uid, gid), b"deep".to_vec()));

        let bundle = build_bundle(MANIFEST, &items);
        let tmp = TempDir::new("deep-acl");
        let into = tmp.open_fd();
        unpack(&into, Cursor::new(&bundle), None).unwrap();

        assert_eq!(lgetxattr(&tmp.path().join("work"), b"system.posix_acl_default").unwrap(), default_acl);
        // First child directory must NOT have inherited system.posix_acl_default or access ACL.
        let child0 = tmp.path().join("work/d0");
        assert!(lgetxattr(&child0, b"system.posix_acl_default").is_err());
        assert!(lgetxattr(&child0, b"system.posix_acl_access").is_err());

        let leaf_path = tmp.path().join(OsStr::from_bytes(&leaf));
        assert_eq!(std::fs::read(&leaf_path).unwrap(), b"deep");
    }

    #[test]
    fn umask_0777_does_not_matter() {
        const ENV: &str = "HOSTSIDE_TEST_UMASK_CHILD";
        if std::env::var_os(ENV).is_none() {
            let exe = std::env::current_exe().unwrap();
            let out = Command::new(exe)
                .args(["--exact", "bundle_unpack::tests::umask_0777_does_not_matter", "--nocapture"])
                .env(ENV, "1")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "umask subprocess failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }

        // Create destination before setting umask(0777); `into` is an existing directory.
        let tmp = TempDir::new("umask-777");
        let into = tmp.open_fd();
        let _old = rustix::process::umask(Mode::from_raw_mode(0o777));
        let (uid, gid) = me();
        let mut f = mk_entry(b"root/sub/f", Kind::File { size: 2, data: vec![(0, 2)] }, 0o644, uid, gid);
        f.xattrs.push((b"user.k".to_vec(), b"v".to_vec()));
        let mut dir_sub = mk_entry(b"root/sub", Kind::Dir, 0o750, uid, gid);
        dir_sub.xattrs.push((b"user.dk".to_vec(), b"dv".to_vec()));
        let items = vec![
            (mk_entry(b"root", Kind::Dir, 0o755, uid, gid), vec![]),
            (dir_sub, vec![]),
            (f, b"hi".to_vec()),
            (mk_entry(b"root/sub/p", Kind::Fifo, 0o640, uid, gid), vec![]),
        ];
        let bundle = build_bundle(MANIFEST, &items);

        unpack(&into, Cursor::new(&bundle), None).unwrap();
        assert_eq!(std::fs::symlink_metadata(tmp.path().join("root")).unwrap().mode() & 0o7777, 0o755);
        assert_eq!(std::fs::symlink_metadata(tmp.path().join("root/sub")).unwrap().mode() & 0o7777, 0o750);
        assert_eq!(lgetxattr(&tmp.path().join("root/sub"), b"user.dk").unwrap(), b"dv");
        assert_eq!(std::fs::symlink_metadata(tmp.path().join("root/sub/f")).unwrap().mode() & 0o7777, 0o644);
        assert_eq!(lgetxattr(&tmp.path().join("root/sub/f"), b"user.k").unwrap(), b"v");
        assert_eq!(std::fs::symlink_metadata(tmp.path().join("root/sub/p")).unwrap().mode() & 0o7777, 0o640);
        assert_eq!(std::fs::symlink_metadata(tmp.path().join(".applied")).unwrap().mode() & 0o7777, 0o600);
    }

    #[test]
    fn empty_bundle_and_hardlink_metadata_and_acl_ordering() {
        let (uid, gid) = me();

        // 1. Empty bundle writes marker and returns 0/0 stats.
        let empty = build_bundle(MANIFEST, &[]);
        let tmp_empty = TempDir::new("empty");
        let into = tmp_empty.open_fd();
        let stats = unpack(&into, Cursor::new(&empty), None).unwrap();
        assert_eq!(stats, Stats { entries: 0, unpacked_bytes: 0 });
        assert!(tmp_empty.path().join(".applied").exists());

        // 2. File with read-only POSIX access ACL listed BEFORE user.* xattr, plus same-dir hard
        // link carrying different mode/mtime that must NOT overwrite the target's metadata.
        let mut ro_acl = Vec::new();
        ro_acl.extend_from_slice(&2u32.to_le_bytes());
        for (tag, perm, id) in [
            (0x01u16, 4u16, u32::MAX), // user::r-- (no write!)
            (0x02u16, 4u16, uid),      // user:<uid>:r--
            (0x04u16, 4u16, u32::MAX), // group::r--
            (0x10u16, 4u16, u32::MAX), // mask::r--
            (0x20u16, 0u16, u32::MAX), // other::---
        ] {
            ro_acl.extend_from_slice(&tag.to_le_bytes());
            ro_acl.extend_from_slice(&perm.to_le_bytes());
            ro_acl.extend_from_slice(&id.to_le_bytes());
        }
        let mut f = mk_entry(b"work/orig", Kind::File { size: 3, data: vec![(0, 3)] }, 0o440, uid, gid);
        f.mtime = (1_700_000_111, 0);
        // Put system.posix_acl_access first to verify ordering still lets user.after succeed.
        f.xattrs = vec![
            (b"system.posix_acl_access".to_vec(), ro_acl.clone()),
            (b"user.after".to_vec(), b"ok".to_vec()),
        ];
        let mut hl = mk_entry(b"work/same_dir_hl", Kind::Hardlink(b"work/orig".to_vec()), 0o777, 0, 0);
        hl.mtime = (1_800_000_000, 0);

        let bundle = build_bundle(
            MANIFEST,
            &[
                (mk_entry(b"work", Kind::Dir, 0o755, uid, gid), vec![]),
                (f, b"abc".to_vec()),
                (hl, vec![]),
            ],
        );
        let tmp = TempDir::new("acl-hl");
        let into = tmp.open_fd();
        unpack(&into, Cursor::new(&bundle), None).unwrap();

        let p_orig = tmp.path().join("work/orig");
        let p_hl = tmp.path().join("work/same_dir_hl");
        let m_orig = std::fs::symlink_metadata(&p_orig).unwrap();
        let m_hl = std::fs::symlink_metadata(&p_hl).unwrap();
        assert_eq!(m_orig.ino(), m_hl.ino());
        assert_eq!(m_orig.nlink(), 2);
        assert_eq!(m_orig.mode() & 0o7777, 0o440);
        assert_eq!(m_orig.mtime(), 1_700_000_111);
        assert_eq!(lgetxattr(&p_orig, b"system.posix_acl_access").unwrap(), ro_acl);
        assert_eq!(lgetxattr(&p_orig, b"user.after").unwrap(), b"ok");
    }

    #[test]
    fn metadata_and_manifest_failures_escape_paths_and_leave_no_marker() {
        let (uid, gid) = me();

        // 1. Non-directory `into` is refused.
        let tmp = TempDir::new("not-dir");
        let file_path = tmp.path().join("f");
        let file_fd: OwnedFd = File::create(&file_path).unwrap().into();
        let empty = build_bundle(MANIFEST, &[]);
        let err = unpack(&file_fd, Cursor::new(&empty), None).unwrap_err();
        assert!(err.message().contains("not a directory"), "unexpected error: {err}");

        // 2. Manifest missing recorded.exported_at is refused before unpacking anything.
        let bad_manifest = build_bundle(
            br#"{"format":1,"recorded":{"sandbox":"sw-1"},"labels":{}}"#,
            &[(mk_entry(b"root", Kind::Dir, 0o755, uid, gid), vec![])],
        );
        let tmp_m = TempDir::new("bad-manifest");
        let into = tmp_m.open_fd();
        let err = unpack(&into, Cursor::new(&bad_manifest), None).unwrap_err();
        assert!(err.message().contains("exported_at"), "unexpected error: {err}");
        assert!(!tmp_m.path().join("root").exists());
        assert!(!tmp_m.path().join(".applied").exists());

        // 3. Invalid uid (u32::MAX) is refused and escapes hostile path bytes.
        let bad_uid = build_bundle(
            MANIFEST,
            &[
                (mk_entry(b"work", Kind::Dir, 0o755, uid, gid), vec![]),
                (mk_entry(b"work/bad\n\"name", Kind::File { size: 0, data: vec![] }, 0o644, u32::MAX, gid), vec![]),
            ],
        );
        let tmp_u = TempDir::new("bad-uid");
        let into = tmp_u.open_fd();
        let err = unpack(&into, Cursor::new(&bad_uid), None).unwrap_err();
        assert!(err.message().contains(r#""work/bad\n\"name""#), "unexpected error: {err}");
        assert!(!err.message().contains('\n'));
        assert!(!tmp_u.path().join(".applied").exists());

        // 4. Unprivileged failed chown/xattr/mknod fails the run with no marker.
        if uid != 0 {
            let bad_chown = build_bundle(
                MANIFEST,
                &[
                    (mk_entry(b"work", Kind::Dir, 0o755, uid, gid), vec![]),
                    (mk_entry(b"work/f", Kind::File { size: 0, data: vec![] }, 0o644, 0, 0), vec![]),
                ],
            );
            let tmp_c = TempDir::new("bad-chown");
            let into = tmp_c.open_fd();
            assert!(unpack(&into, Cursor::new(&bad_chown), None).is_err());
            assert!(!tmp_c.path().join(".applied").exists());

            let mut bad_x = mk_entry(b"work/x", Kind::File { size: 0, data: vec![] }, 0o644, uid, gid);
            bad_x.xattrs.push((b"trusted.nope".to_vec(), b"1".to_vec()));
            let bad_xattr = build_bundle(
                MANIFEST,
                &[(mk_entry(b"work", Kind::Dir, 0o755, uid, gid), vec![]), (bad_x, vec![])],
            );
            let tmp_x = TempDir::new("bad-xattr");
            let into = tmp_x.open_fd();
            assert!(unpack(&into, Cursor::new(&bad_xattr), None).is_err());
            assert!(!tmp_x.path().join(".applied").exists());

            let bad_wh = build_bundle(
                MANIFEST,
                &[
                    (mk_entry(b"root", Kind::Dir, 0o755, uid, gid), vec![]),
                    (mk_entry(b"root/wh", Kind::Whiteout, 0o600, uid, gid), vec![]),
                ],
            );
            let tmp_w = TempDir::new("bad-wh");
            let into = tmp_w.open_fd();
            // Linux 5.8 lets anyone make a 0:0 device, but not every filesystem does (an overlay
            // refuses it): the marker is there exactly when the whiteout is.
            let made = unpack(&into, Cursor::new(&bad_wh), None).is_ok();
            assert_eq!(tmp_w.path().join(".applied").exists(), made);
            assert_eq!(tmp_w.path().join("root/wh").symlink_metadata().is_ok(), made);

            // 5. Symlink xattr uses lsetxattr (no-follow): user.* is forbidden on symlinks (EPERM)
            // even though it would succeed on the target regular file if followed.
            let mut sym_x = mk_entry(b"work/sym", Kind::Symlink(b"target".to_vec()), 0o777, uid, gid);
            sym_x.xattrs.push((b"user.must_not_follow".to_vec(), b"bad".to_vec()));
            let bad_sym_x = build_bundle(
                MANIFEST,
                &[
                    (mk_entry(b"work", Kind::Dir, 0o755, uid, gid), vec![]),
                    (mk_entry(b"work/target", Kind::File { size: 1, data: vec![(0, 1)] }, 0o600, uid, gid), b"t".to_vec()),
                    (sym_x, vec![]),
                ],
            );
            let tmp_s = TempDir::new("sym-xattr-nofollow");
            let into = tmp_s.open_fd();
            let err = unpack(&into, Cursor::new(&bad_sym_x), None).unwrap_err();
            assert!(err.message().contains("work/sym"), "unexpected error: {err}");
            assert!(lgetxattr(&tmp_s.path().join("work/target"), b"user.must_not_follow").is_err());
            assert!(!tmp_s.path().join(".applied").exists());
        }
    }

    #[test]
    fn many_directories_exercise_index_resizing() {
        let (uid, gid) = me();
        let mut items = vec![(mk_entry(b"work", Kind::Dir, 0o755, uid, gid), vec![])];
        for i in 0..300u32 {
            let p = format!("work/d{i}");
            items.push((mk_entry(p.as_bytes(), Kind::Dir, 0o750, uid, gid), vec![]));
        }
        let bundle = build_bundle(MANIFEST, &items);
        let tmp = TempDir::new("many-dirs");
        let into = tmp.open_fd();
        let stats = unpack(&into, Cursor::new(&bundle), None).unwrap();
        assert_eq!(stats.entries, 301);
        assert_eq!(std::fs::symlink_metadata(tmp.path().join("work/d299")).unwrap().mode() & 0o7777, 0o750);
    }

    fn run_in_unshare(args: &[&str], test_name: &str, env_key: &str) {
        let exe = std::env::current_exe().unwrap();
        let probe = Command::new("unshare").args(args).arg("true").output();
        match probe {
            Ok(o) if o.status.success() => {}
            Ok(o) => {
                eprintln!(
                    "skipping {test_name}: `unshare {}` not allowed ({})",
                    args.join(" "),
                    String::from_utf8_lossy(&o.stderr).trim()
                );
                return;
            }
            Err(e) => {
                eprintln!("skipping {test_name}: `unshare` unavailable ({e})");
                return;
            }
        }
        let out = Command::new("unshare")
            .args(args)
            .arg(exe)
            .args(["--exact", test_name, "--nocapture"])
            .env(env_key, "1")
            .output()
            .unwrap();
        // Forward any printed skip reasons from the child.
        if !out.stderr.is_empty() {
            eprint!("{}", String::from_utf8_lossy(&out.stderr));
        }
        assert!(
            out.status.success(),
            "unshare child failed for {test_name}:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    struct MountedTmpfs {
        dir: TempDir,
    }

    impl MountedTmpfs {
        fn try_mount(tag: &str, opts: &str) -> Result<Self, String> {
            let dir = TempDir::new(tag);
            let out = Command::new("mount")
                .args(["-t", "tmpfs", "-o", opts, "tmpfs"])
                .arg(dir.path())
                .output()
                .map_err(|e| format!("mount failed to run: {e}"))?;
            if !out.status.success() {
                return Err(format!("mount tmpfs refused: {}", String::from_utf8_lossy(&out.stderr).trim()));
            }
            Ok(Self { dir })
        }

        fn open_fd(&self) -> OwnedFd {
            self.dir.open_fd()
        }

        fn path(&self) -> &Path {
            self.dir.path()
        }
    }

    impl Drop for MountedTmpfs {
        fn drop(&mut self) {
            let _ = Command::new("umount").arg(self.dir.path()).status();
        }
    }

    #[test]
    fn enospc_on_small_tmpfs_leaves_no_marker() {
        const ENV: &str = "HOSTSIDE_TEST_ENOSPC_NS";
        if std::env::var_os(ENV).is_none() {
            run_in_unshare(&["-Urm"], "bundle_unpack::tests::enospc_on_small_tmpfs_leaves_no_marker", ENV);
            return;
        }
        let tmpfs = match MountedTmpfs::try_mount("enospc", "size=1m") {
            Ok(t) => t,
            Err(reason) => {
                eprintln!("skipping ENOSPC tmpfs test: {reason}");
                return;
            }
        };

        let (uid, gid) = me();
        let data = vec![0x5a; 2 << 20];
        let bundle = build_bundle(
            MANIFEST,
            &[
                (mk_entry(b"work", Kind::Dir, 0o755, uid, gid), vec![]),
                (
                    mk_entry(b"work/too_big", Kind::File { size: data.len() as u64, data: vec![(0, data.len() as u64)] }, 0o644, uid, gid),
                    data,
                ),
            ],
        );
        let into = tmpfs.open_fd();
        // Pass a generous explicit cap so writing actually hits the filesystem's ENOSPC.
        let err = unpack(&into, Cursor::new(&bundle), Some(10 << 20)).unwrap_err();
        assert!(err.message().contains("work/too_big"), "unexpected error: {err}");
        assert!(
            err.message().to_ascii_lowercase().contains("space"),
            "expected ENOSPC error, got: {err}"
        );
        assert!(!tmpfs.path().join(".applied").exists());
    }

    #[test]
    fn directory_attributes_past_the_memory_cap_are_refused() {
        let (uid, gid) = (rustix::process::getuid().as_raw(), rustix::process::getgid().as_raw());
        let mut entries = vec![(mk_entry(b"work", Kind::Dir, 0o755, uid, gid), vec![])];
        for i in 0..600 {
            let mut e = mk_entry(format!("work/d{i}").as_bytes(), Kind::Dir, 0o755, uid, gid);
            e.xattrs = (0..4).map(|k| (format!("system.k{k}").into_bytes(), vec![0u8; 64 * 1024 - 1])).collect();
            entries.push((e, vec![]));
        }
        let bundle = build_bundle(MANIFEST, &entries);
        assert!(bundle.len() < 2 * 1024 * 1024, "{}", bundle.len());
        let tmp = TempDir::new("mem-cap");
        let err = unpack(&tmp.open_fd(), Cursor::new(&bundle), None).unwrap_err();
        assert!(err.message().contains("128 MiB of memory") && err.message().contains("work/d5"), "{err}");
        assert!(!tmp.path().join(".applied").exists());
    }

    #[test]
    fn privileged_whiteout_capability_foreign_owner_and_trusted_xattr() {
        const ENV: &str = "HOSTSIDE_TEST_PRIV_NS";
        if std::env::var_os(ENV).is_none() && rustix::process::getuid().as_raw() != 0 {
            run_in_unshare(
                &["-Urm"],
                "bundle_unpack::tests::privileged_whiteout_capability_foreign_owner_and_trusted_xattr",
                ENV,
            );
            return;
        }

        // Use a private tmpfs when available (overlayfs /tmp disallows mknod 0:0 in a userns).
        let maybe_tmpfs = MountedTmpfs::try_mount("priv", "size=8m").ok();
        let fallback_dir = TempDir::new("priv-fallback");
        let base_path = maybe_tmpfs.as_ref().map_or_else(|| fallback_dir.path(), MountedTmpfs::path);

        let (uid, gid) = me();

        // 1. Whiteout (char 0:0 under root/) and security.capability + setuid (0o4755).
        // V2 capability: magic 0x02000001 (VFS_CAP_REVISION_2 | VFS_CAP_FLAGS_EFFECTIVE),
        // permitted = CAP_NET_BIND_SERVICE (bit 10).
        let mut cap_v2 = Vec::with_capacity(20);
        for word in [0x0200_0001u32, 1 << 10, 0, 0, 0] {
            cap_v2.extend_from_slice(&word.to_le_bytes());
        }

        let probe_wh = base_path.join("probe-wh");
        let wh_allowed = fs::mknodat(
            fs::CWD,
            &probe_wh,
            FileType::CharacterDevice,
            Mode::from_raw_mode(0o600),
            fs::makedev(0, 0),
        )
        .is_ok();
        let _ = std::fs::remove_file(&probe_wh);

        let probe_cap = base_path.join("probe-cap");
        let cap_allowed = File::create(&probe_cap)
            .ok()
            .and_then(|f| set_fd_xattr(&OwnedFd::from(f), b"security.capability", &cap_v2).ok())
            .is_some();
        let _ = std::fs::remove_file(&probe_cap);

        if wh_allowed || cap_allowed {
            let sub = base_path.join("case1");
            std::fs::create_dir(&sub).unwrap();
            let into = fs::openat(fs::CWD, &sub, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty()).unwrap();
            let mut items = vec![(mk_entry(b"root", Kind::Dir, 0o755, uid, gid), vec![])];
            if wh_allowed {
                let mut wh = mk_entry(b"root/deleted", Kind::Whiteout, 0o600, uid, gid);
                wh.mtime = (1_700_000_050, 42);
                items.push((wh, vec![]));
            } else {
                eprintln!("skipping whiteout check: mknod c 0 0 not permitted in this namespace");
            }
            if cap_allowed {
                let mut bin = mk_entry(b"root/bin", Kind::File { size: 4, data: vec![(0, 4)] }, 0o4755, uid, gid);
                bin.xattrs.push((b"security.capability".to_vec(), cap_v2.clone()));
                items.push((bin, b"elf!".to_vec()));
            } else {
                eprintln!("skipping security.capability check: not permitted in this namespace");
            }
            let bundle = build_bundle(MANIFEST, &items);
            unpack(&into, Cursor::new(&bundle), None).unwrap();
            assert!(sub.join(".applied").exists());

            if wh_allowed {
                let m = std::fs::symlink_metadata(sub.join("root/deleted")).unwrap();
                assert!(m.file_type().is_char_device());
                assert_eq!(m.rdev(), fs::makedev(0, 0));
                assert_eq!(m.mode() & 0o7777, 0o600);
                assert_eq!((m.mtime(), m.mtime_nsec()), (1_700_000_050, 42));
            }
            if cap_allowed {
                let p = sub.join("root/bin");
                let m = std::fs::symlink_metadata(&p).unwrap();
                assert_eq!(m.mode() & 0o7777, 0o4755);
                assert_eq!(lgetxattr(&p, b"security.capability").unwrap(), cap_v2);
            }
        } else {
            eprintln!("skipping whiteout and security.capability checks: neither permitted in this namespace");
        }

        // 2. Foreign owners (uid 1, gid 1) — needs real root or multi-uid userns mapping.
        let probe_own = base_path.join("probe-own");
        let foreign_owner_allowed = File::create(&probe_own)
            .ok()
            .and_then(|f| fs::fchown(&f, Some(Uid::from_raw(1)), Some(Gid::from_raw(1))).ok())
            .is_some();
        let _ = std::fs::remove_file(&probe_own);

        if foreign_owner_allowed {
            let sub = base_path.join("case-owner");
            std::fs::create_dir(&sub).unwrap();
            let into = fs::openat(fs::CWD, &sub, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty()).unwrap();
            let items = vec![
                (mk_entry(b"root", Kind::Dir, 0o755, 1, 1), vec![]),
                (mk_entry(b"root/owned", Kind::File { size: 1, data: vec![(0, 1)] }, 0o600, 1, 1), b"x".to_vec()),
                (mk_entry(b"root/sym", Kind::Symlink(b"owned".to_vec()), 0o777, 1, 1), vec![]),
            ];
            let bundle = build_bundle(MANIFEST, &items);
            unpack(&into, Cursor::new(&bundle), None).unwrap();
            for rel in ["root", "root/owned", "root/sym"] {
                let m = std::fs::symlink_metadata(sub.join(rel)).unwrap();
                assert_eq!((m.uid(), m.gid()), (1, 1), "{rel}");
            }
        } else {
            eprintln!("skipping foreign owner check: chown to uid/gid 1 not permitted in single-uid user namespace");
        }

        // 3. trusted.* xattrs (overlay opaque dir + symlink xattr) — needs CAP_SYS_ADMIN in init_user_ns.
        let probe_trusted = base_path.join("probe-trusted");
        let trusted_allowed = File::create(&probe_trusted)
            .ok()
            .and_then(|f| set_fd_xattr(&OwnedFd::from(f), b"trusted.probe", b"y").ok())
            .is_some();
        let _ = std::fs::remove_file(&probe_trusted);

        if trusted_allowed {
            let sub = base_path.join("case-trusted");
            std::fs::create_dir(&sub).unwrap();
            let into = fs::openat(fs::CWD, &sub, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty()).unwrap();
            let mut dir = mk_entry(b"root/opaque", Kind::Dir, 0o755, uid, gid);
            dir.xattrs.push((b"trusted.overlay.opaque".to_vec(), b"y".to_vec()));
            let mut sym = mk_entry(b"root/sym", Kind::Symlink(b"opaque".to_vec()), 0o777, uid, gid);
            sym.xattrs.push((b"trusted.link".to_vec(), b"ok".to_vec()));
            let bundle = build_bundle(
                MANIFEST,
                &[
                    (mk_entry(b"root", Kind::Dir, 0o755, uid, gid), vec![]),
                    (dir, vec![]),
                    (sym, vec![]),
                ],
            );
            unpack(&into, Cursor::new(&bundle), None).unwrap();
            assert_eq!(lgetxattr(&sub.join("root/opaque"), b"trusted.overlay.opaque").unwrap(), b"y");
            assert_eq!(lgetxattr(&sub.join("root/sym"), b"trusted.link").unwrap(), b"ok");
        } else {
            eprintln!("skipping trusted.* xattr check: requires CAP_SYS_ADMIN in initial user namespace");
        }
    }
}
