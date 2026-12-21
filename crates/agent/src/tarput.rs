//! An upload: a tar, checked whole before a byte of it is written, then
//! unpacked beside the workspace and moved in.
//!
//! Three passes over the archive, which is a file on the workspace (`.sb`,
//! the agent's own directory there), never in memory:
//!
//! 1. **Validation.** Every entry's path is relative, with no `..` and no
//!    root; every entry is a directory, a regular file or a symlink whose
//!    target, followed lexically from the entry's directory, stays inside
//!    the destination. Nothing else is taken: no hard links, no devices, no
//!    fifos, no sparse files. One bad entry refuses the whole upload
//!    (`escape` or `unsupported_entry`) and nothing is written. A pax global
//!    header (`g`, as `git archive` writes first, with the commit id) is
//!    metadata, not an entry: validation and extraction both pass over it,
//!    and none of its keywords is applied, so each entry's path is its own
//!    header's.
//! 2. **Extraction** into a fresh staging directory under `.sb`, where no
//!    symlink can be walked: every operation is relative to verified
//!    directory descriptors. Every path written is the sandbox user's, with the
//!    entry's mode and nothing above `0777`.
//! 3. **The move**: each top-level entry of the staging tree is renamed
//!    into the destination, descending where both are directories, so a
//!    tree already there is merged with, not replaced.
//!
//! The destination itself is made one component at a time from `/work`,
//! and a component that exists must be a directory and not a symlink.

use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::collections::{HashMap, VecDeque};
use std::ffi::CString;
use std::fs::File;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Component, Path, PathBuf};

/// Why an upload is refused, before anything is written.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// A path or a link target that would leave the destination.
    Escape,
    /// An entry of a kind the agent does not take.
    Unsupported,
    /// The archive does not read as a tar.
    BadTar,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub files: u32,
    pub dirs: u32,
    pub symlinks: u32,
}

/// Inspect raw headers before the tar parser can allocate extension payloads.
struct MetadataLimit<'a, R> {
    sparse: &'a std::cell::Cell<bool>,
    inner: R,
    header: [u8; 512],
    pos: usize,
    remaining: u64,
    data_remaining: u64,
    pax: Option<Vec<u8>>,
    pax_size: Option<u64>,
}

impl<'a, R> MetadataLimit<'a, R> {
    fn new(inner: R, sparse: &'a std::cell::Cell<bool>) -> Self {
        Self { inner, sparse, header: [0; 512], pos: 512, remaining: 0, data_remaining: 0, pax: None, pax_size: None }
    }
}

impl<R: Read> Read for MetadataLimit<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() { return Ok(0); }
        if self.pos < 512 {
            let n = buf.len().min(512 - self.pos);
            buf[..n].copy_from_slice(&self.header[self.pos..self.pos + n]);
            self.pos += n;
            return Ok(n);
        }
        if self.remaining > 0 {
            let limit = buf.len().min(self.remaining.min(usize::MAX as u64) as usize);
            let n = self.inner.read(&mut buf[..limit])?;
            if n == 0 { return Ok(0); }
            let data = n.min(self.data_remaining.min(usize::MAX as u64) as usize);
            if let Some(pax) = &mut self.pax { pax.extend_from_slice(&buf[..data]); }
            self.data_remaining -= data as u64;
            self.remaining -= n as u64;
            if self.remaining == 0 {
                if let Some(pax) = self.pax.take() { self.pax_size = pax_size(&pax); }
            }
            return Ok(n);
        }
        let mut got = 0;
        while got < 512 {
            let n = self.inner.read(&mut self.header[got..])?;
            if n == 0 {
                if got == 0 { return Ok(0); }
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short tar header"));
            }
            got += n;
        }
        let mut header = tar::Header::new_gnu();
        header.as_mut_bytes().copy_from_slice(&self.header);
        let raw_size = if self.header.iter().all(|&b| b == 0) { 0 } else { header.entry_size()? };
        let kind = self.header[156];
        if kind == b'S' { self.sparse.set(true); return Err(io_other("sparse tar entry")); }
        let extension = matches!(kind, b'L' | b'K' | b'x' | b'g');
        if extension && raw_size > 64 * 1024 { return Err(io_other("tar metadata too large")); }
        let size = if extension { raw_size } else { self.pax_size.take().unwrap_or(raw_size) };
        self.data_remaining = size;
        self.remaining = size.checked_add(511).ok_or_else(|| io_other("tar size overflow"))? & !511;
        let recognized = header.as_gnu().is_some() || header.as_ustar().is_some();
        if kind == b'x' && recognized {
            self.pax = Some(Vec::new());
        } else if kind == b'g' || (extension && !recognized) {
            // Such a header is returned as an entry and ends the current
            // set of per-entry extensions in the tar parser.
            self.pax_size = None;
        }
        if self.remaining == 0 {
            if let Some(pax) = self.pax.take() { self.pax_size = pax_size(&pax); }
        }
        self.pos = 0;
        self.read(buf)
    }
}

// Match the tar parser's PAX size override so subsequent raw headers stay aligned.
fn pax_size(bytes: &[u8]) -> Option<u64> {
    for line in bytes.split(|&b| b == b'\n') {
        if line.is_empty() { return None; }
        let space = line.iter().position(|&b| b == b' ')?;
        let len: usize = std::str::from_utf8(&line[..space]).ok()?.parse().ok()?;
        if line.len() + 1 != len { return None; }
        let record = &line[space + 1..];
        let equal = record.iter().position(|&b| b == b'=')?;
        if &record[..equal] == b"size" {
            return std::str::from_utf8(&record[equal + 1..]).ok()?.parse().ok();
        }
    }
    None
}

/// Pass 1: every entry, judged.
pub fn validate<R: Read>(archive: tar::Archive<R>, at_work_root: bool) -> Result<Stats, Refusal> {
    let sparse = std::cell::Cell::new(false);
    let mut archive = tar::Archive::new(MetadataLimit::new(archive.into_inner(), &sparse));
    let mut paths = Paths::default();
    let mut stats = Stats::default();
    let refusal = |_| if sparse.get() { Refusal::Unsupported } else { Refusal::BadTar };
    let entries = archive.entries().map_err(refusal)?;
    for entry in entries {
        let entry = entry.map_err(refusal)?;
        if passed_over(&entry) {
            continue;
        }
        check_entry(&entry, &mut stats)?;
        paths.check(&entry, at_work_root)?;
    }
    paths.check_links()?;
    Ok(stats)
}

/// A pax global header (`g`): metadata for the archive, not an entry to write. The tar crate
/// folds a GNU long name and a pax `x` header into the entry they describe, but hands a `g`
/// header on as an entry of its own; `git archive` writes one first, carrying the commit id
/// (HS-55). Its keywords are not applied to what follows: each entry's path and type stay its
/// own header's, judged by [`check_entry`] as any other.
fn passed_over<R: Read>(entry: &tar::Entry<'_, R>) -> bool {
    entry.header().entry_type().is_pax_global_extensions()
}

/// Pass 2: everything written, as the sandbox user, under `stage`.
pub fn extract<R: Read>(
    archive: tar::Archive<R>,
    stage: &Path,
    user: (u32, u32),
    at_work_root: bool,
) -> io::Result<Stats> {
    let sparse = std::cell::Cell::new(false);
    let mut archive = tar::Archive::new(MetadataLimit::new(archive.into_inner(), &sparse));
    let stage_fd = open_dir(stage)?;
    let mut stats = Stats::default();
    let mut paths = Paths::default();
    let mut dir_modes: HashMap<Vec<CString>, u32> = HashMap::new();
    for entry in archive.entries()? {
        let mut entry = entry?;
        if passed_over(&entry) { continue; }
        check_entry(&entry, &mut stats).map_err(|r| io_other(format!("{r:?}")))?;
        paths.check(&entry, at_work_root).map_err(|r| io_other(format!("{r:?}")))?;
        let bytes = entry.path_bytes();
        if too_long(&bytes) { return Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG)); }
        let path = Path::new(std::ffi::OsStr::from_bytes(&bytes));
        let names: Vec<CString> = path.components().filter_map(|c| match c { Component::Normal(n) => Some(n), _ => None })
            .map(|name| CString::new(name.as_bytes()).map_err(|_| io_other("NUL in path")))
            .collect::<io::Result<_>>()?;
        let kind = entry.header().entry_type();
        let mode = entry.header().mode().unwrap_or(0o644) & 0o777;
        let mut parent = stage_fd.try_clone()?;
        for name in &names[..names.len().saturating_sub(1)] {
            let child = stage_dir(&parent, name)?;
            chown_fd(&child, user)?;
            parent = child;
        }
        if names.is_empty() {
            if kind.is_dir() { chown_fd(&parent, user)?; dir_modes.insert(names, mode); continue; }
            return Err(io_other("empty path"));
        }
        let name = &names[names.len() - 1];
        if kind.is_dir() {
            let fd = stage_dir(&parent, name)?;
            chown_fd(&fd, user)?;
            dir_modes.insert(names, mode);
        } else if kind.is_symlink() {
            let target = entry.link_name_bytes().ok_or_else(|| io_other("missing link target"))?;
            let target = CString::new(target.as_ref()).map_err(|_| io_other("NUL in link"))?;
            rustix::fs::symlinkat(&target, &parent, name)?;
            rustix::fs::chownat(&parent, name, Some(rustix::process::Uid::from_raw(user.0)),
                Some(rustix::process::Gid::from_raw(user.1)), rustix::fs::AtFlags::SYMLINK_NOFOLLOW)?;
        } else {
            let fd = crate::files::open_beneath(parent.as_raw_fd(), name,
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC, 0o600)?;
            let mut file = File::from(fd);
            io::copy(&mut entry, &mut file)?;
            rustix::fs::fchown(&file, Some(rustix::process::Uid::from_raw(user.0)),
                Some(rustix::process::Gid::from_raw(user.1)))?;
            rustix::fs::fchmod(&file, rustix::fs::Mode::from_raw_mode(mode))?;
        }
    }
    paths.check_links().map_err(|r| io_other(format!("{r:?}")))?;
    // Parents may precede children in the archive; apply children's modes first
    // so a restrictive parent does not prevent reopening its children.
    let mut dir_modes: Vec<_> = dir_modes.into_iter().collect();
    dir_modes.sort_by_key(|(names, _)| std::cmp::Reverse(names.len()));
    for (names, mode) in dir_modes {
        let mut fd = stage_fd.try_clone()?;
        for name in names {
            fd = open_beneath(&fd, &name)?;
        }
        rustix::fs::fchmod(&fd, rustix::fs::Mode::from_raw_mode(mode))?;
    }
    Ok(stats)
}

fn chown_fd(fd: &OwnedFd, user: (u32, u32)) -> io::Result<()> {
    rustix::fs::fchown(fd, Some(rustix::process::Uid::from_raw(user.0)),
        Some(rustix::process::Gid::from_raw(user.1))).map_err(Into::into)
}

fn stage_dir(parent: &OwnedFd, name: &std::ffi::CStr) -> io::Result<OwnedFd> {
    match rustix::fs::mkdirat(parent, name, rustix::fs::Mode::from_raw_mode(0o755)) {
        Ok(()) | Err(rustix::io::Errno::EXIST) => {}
        Err(e) => return Err(e.into()),
    }
    open_beneath(parent, name)
}

#[derive(Default)]
struct Paths { seen: HashMap<PathBuf, bool>, links: HashMap<PathBuf, PathBuf> }
impl Paths {
    fn check<R: Read>(&mut self, entry: &tar::Entry<'_, R>, at_work_root: bool) -> Result<(), Refusal> {
        let bytes = entry.path_bytes();
        let mut path = PathBuf::new();
        for part in Path::new(std::ffi::OsStr::from_bytes(&bytes)).components() {
            if let Component::Normal(name) = part {
                if path.as_os_str().is_empty() && at_work_root && name == ".sb" { return Err(Refusal::Escape); }
                if self.links.contains_key(&path) { return Err(Refusal::Escape); }
                path.push(name);
            }
        }
        let is_dir = entry.header().entry_type().is_dir();
        if let Some(previous_is_dir) = self.seen.insert(path.clone(), is_dir) {
            if !previous_is_dir || !is_dir { return Err(Refusal::Escape); }
        }
        if entry.header().entry_type().is_symlink() {
            let target = entry.link_name_bytes().ok_or(Refusal::BadTar)?;
            self.links.insert(path, PathBuf::from(std::ffi::OsStr::from_bytes(&target)));
        }
        Ok(())
    }

    fn check_links(&self) -> Result<(), Refusal> {
        for (link, target) in &self.links {
            let mut resolved = link.parent().unwrap_or(Path::new("")).to_path_buf();
            let mut pending: VecDeque<_> = target.components().map(|c| c.as_os_str().to_os_string()).collect();
            let mut traversals = 0;
            while let Some(part) = pending.pop_front() {
                if part == "." { continue; }
                if part == ".." {
                    if !resolved.pop() { return Err(Refusal::Escape); }
                    continue;
                }
                resolved.push(&part);
                if let Some(next) = self.links.get(&resolved) {
                    traversals += 1;
                    if traversals > 40 { break; } // The kernel refuses a longer link chain.
                    resolved.pop();
                    for component in next.components().rev() {
                        pending.push_front(component.as_os_str().to_os_string());
                    }
                }
            }
        }
        Ok(())
    }
}

/// A path with a component over `NAME_MAX` (255) bytes, or the whole over `PATH_MAX` (4096).
fn too_long(path: &[u8]) -> bool {
    path.len() >= 4096 || path.split(|&b| b == b'/').any(|c| c.len() > 255)
}

fn io_other(what: impl Into<String>) -> io::Error {
    io::Error::other(what.into())
}

fn check_entry<R: Read>(entry: &tar::Entry<'_, R>, stats: &mut Stats) -> Result<(), Refusal> {
    let path = entry.path_bytes();
    let depth = match components(std::path::Path::new(std::ffi::OsStr::from_bytes(&path))) {
        Some(0) => 0,
        Some(n) => n,
        None => return Err(Refusal::Escape),
    };
    let kind = entry.header().entry_type();
    if kind.is_dir() {
        stats.dirs += 1;
        return Ok(());
    }
    if depth == 0 {
        // A file, a link or anything else with no name of its own.
        return Err(Refusal::Escape);
    }
    if kind.is_symlink() {
        let Some(target) = entry.link_name_bytes() else {
            return Err(Refusal::BadTar);
        };
        // Followed lexically from the entry's directory, the target must
        // never climb above the destination: it may only go as far up as
        // the entry's own directory is deep.
        if climbs(std::path::Path::new(std::ffi::OsStr::from_bytes(&target)), depth - 1) {
            return Err(Refusal::Escape);
        }
        stats.symlinks += 1;
        return Ok(());
    }
    if kind.is_file() || kind.is_contiguous() {
        stats.files += 1;
        return Ok(());
    }
    Err(Refusal::Unsupported)
}

/// The depth a path ends at: the count of its normal components, if it is
/// relative and holds no `..` at all (where `..` climbs to is the
/// filesystem's business, not a tar reader's); `None` otherwise.
fn components(path: &Path) -> Option<usize> {
    let mut depth = 0usize;
    for c in path.components() {
        match c {
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            Component::RootDir | Component::Prefix(_) | Component::ParentDir => return None,
        }
    }
    Some(depth)
}

/// Whether a relative path, followed from a directory `start` levels under
/// the destination, climbs above the destination or is absolute.
fn climbs(path: &Path, start: usize) -> bool {
    let mut depth = start;
    for c in path.components() {
        match c {
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            Component::RootDir | Component::Prefix(_) => return true,
            Component::ParentDir => match depth.checked_sub(1) {
                Some(d) => depth = d,
                None => return true,
            },
        }
    }
    false
}

/// Pass 3: the staging tree `src` into the directory open as `dst`, both
/// on the workspace. Every step on the destination is relative to a
/// directory's own descriptor, opened through its parent's without
/// following a symlink ([`crate::files::open_beneath`]): a symlink the
/// sandbox's own code puts in the way between one step and the next is
/// refused (`ELOOP`), never walked, and is then replaced, as `rename`
/// replaces a link without following it.
pub fn merge(src: &Path, dst: OwnedFd) -> io::Result<()> {
    // The errors of the merge keep their errno (what is said of them is closed words, never paths):
    // `files.rs` tells the upload's own doing from a fault by it.
    // The staging tree is the agent's own: a fault or a sabotage there is no doing of the
    // upload, so its errors are given no errno (`io_error`), unlike a member's path or the
    // destination's.
    let src_fd = open_dir(src).map_err(|e| io_other(format!("open_dir: {}", e.kind())))?;
    let r = merge_in(src, &src_fd, &dst);
    drop(src_fd);
    if r.is_ok() {
        std::fs::remove_dir(src).map_err(|e| io_other(format!("remove_dir: {}", e.kind())))?;
    }
    r
}

fn open_dir(path: &Path) -> io::Result<OwnedFd> {
    let dir = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC).open(path)?;
    Ok(OwnedFd::from(dir))
}

fn merge_in(src: &Path, src_fd: &OwnedFd, dst: &OwnedFd) -> io::Result<()> {
    // The listing is taken whole before anything is moved or removed: a
    // directory changed under an iteration may be read twice over.
    let mut entries = Vec::new();
    // The staging tree's own faults, not the upload's: no errno goes up from the listing.
    let staging = |what: &str, e: io::Error| io_other(format!("{what}: {}", e.kind()));
    for entry in std::fs::read_dir(src).map_err(|e| staging("read_dir", e))? {
        let entry = entry.map_err(|e| staging("read_dir", e))?;
        entries.push((entry.file_name(), entry.file_type().map_err(|e| staging("file_type", e))?));
    }
    for (name, kind) in entries {
        let cname = std::ffi::CString::new(name.as_bytes()).map_err(|_| io_other("a NUL"))?;
        if kind.is_dir() {
            let child_src = open_beneath(src_fd, &cname).map_err(|e| io_other(format!("open_beneath: {}", e.kind())))?;
            let child_dst = make_or_open_dir(dst, &cname)?;
            merge_in(&src.join(&name), &child_src, &child_dst)?;
            // Empty now: the staging tree leaves nothing behind.
            drop(child_src);
            let rc = unsafe { libc::unlinkat(src_fd.as_raw_fd(), cname.as_ptr(), libc::AT_REMOVEDIR) };
            if rc < 0 {
                return Err(io_other(format!("rmdir: {}", io::Error::last_os_error().kind())));
            }
            continue;
        }
        // A file or a symlink: renamed into place. rename replaces a file or
        // a symlink of the same name; onto a directory it fails.
        let rc = unsafe { libc::renameat(src_fd.as_raw_fd(), cname.as_ptr(), dst.as_raw_fd(), cname.as_ptr()) };
        if rc < 0 {
            // EISDIR, ENOTDIR, ENOTEMPTY: a directory where the upload puts a file, and the
            // like; the errno says which, and `files.rs` answers it.
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn open_beneath(dir: &OwnedFd, name: &std::ffi::CStr) -> io::Result<OwnedFd> {
    crate::files::open_beneath(dir.as_raw_fd(), name, libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC, 0)
}

/// The destination's subdirectory `name`, opened: made if there is nothing
/// of the name; a file or a symlink of the name in the way is removed
/// first (the link itself, never what it points at), a directory opened.
fn make_or_open_dir(dst: &OwnedFd, cname: &std::ffi::CStr) -> io::Result<OwnedFd> {
    match open_beneath(dst, cname) {
        Ok(fd) => return Ok(fd),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) if crate::files::is_in_the_way(&e) => {
            let rc = unsafe { libc::unlinkat(dst.as_raw_fd(), cname.as_ptr(), 0) };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Err(e) => return Err(e),
    }
    let rc = unsafe { libc::mkdirat(dst.as_raw_fd(), cname.as_ptr(), 0o755) };
    if rc < 0 {
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::AlreadyExists {
            return Err(e);
        }
    }
    unsafe {
        libc::fchownat(dst.as_raw_fd(), cname.as_ptr(), crate::files::USER.0, crate::files::USER.1, libc::AT_SYMLINK_NOFOLLOW);
    }
    open_beneath(dst, cname)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    type TarEntrySpec<'a> = (&'a str, &'a [u8], tar::EntryType, Option<&'a [u8]>);

    /// A tar with the entries as given, names written raw into the header so
    /// that `..` and a leading `/` can be asked for, as a hostile archive has them.
    fn tar_of(entries: &[TarEntrySpec<'_>]) -> Vec<u8> {
        let mut out = Vec::new();
        for (path, data, kind, link) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(if kind.is_dir() { 0o755 } else { 0o644 });
            header.set_entry_type(*kind);
            header.set_mtime(1_700_000_000);
            let name = path.as_bytes();
            assert!(name.len() <= 100, "the test's names are short");
            header.as_mut_bytes()[..name.len()].copy_from_slice(name);
            if let Some(l) = link {
                let l: &[u8] = l;
                header.as_mut_bytes()[157..157 + l.len()].copy_from_slice(l);
            }
            header.set_cksum();
            out.extend_from_slice(header.as_bytes());
            out.extend_from_slice(data);
            let pad = (512 - data.len() % 512) % 512;
            out.extend(std::iter::repeat_n(0u8, pad));
        }
        out.extend(std::iter::repeat_n(0u8, 1024));
        out
    }

    fn validate_bytes(bytes: &[u8]) -> Result<Stats, Refusal> {
        validate(tar::Archive::new(bytes), false)
    }

    #[test]
    fn refuses_symlink_collapse_and_duplicates() {
        let base = std::env::temp_dir().join(format!("hostside-collapse-{}", std::process::id()));
        let stage = base.join("stage");
        std::fs::create_dir_all(&stage).unwrap();
        let outside = base.join("outside");
        std::fs::write(&outside, b"unchanged").unwrap();
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o600)).unwrap();
        // If `a/b/c/d/s` replaces `s` with `..` (pointing at `base`), the
        // directory mode queued for `s/outside` would instead chmod `outside`.
        let bytes = tar_of(&[
            ("a/b/c/d", b"", tar::EntryType::Symlink, Some(b"../../..")),
            ("s", b"", tar::EntryType::Symlink, Some(b".")),
            ("s/outside", b"", tar::EntryType::Directory, None),
            ("a/b/c/d/s", b"", tar::EntryType::Symlink, Some(b"..")),
        ]);
        assert_eq!(validate_bytes(&bytes), Err(Refusal::Escape));
        let user = (rustix::process::getuid().as_raw(), rustix::process::getgid().as_raw());
        assert!(extract(tar::Archive::new(bytes.as_slice()), &stage, user, false).is_err());
        assert_eq!(std::fs::read(&outside).unwrap(), b"unchanged");
        assert_eq!(std::fs::metadata(&outside).unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::remove_dir_all(base).unwrap();
        let bytes = tar_of(&[("a", b"", tar::EntryType::Regular, None), ("./a", b"", tar::EntryType::Regular, None)]);
        assert_eq!(validate_bytes(&bytes), Err(Refusal::Escape));
        let bytes = tar_of(&[("a", b"", tar::EntryType::Symlink, Some(b".")), ("d/x", b"", tar::EntryType::Symlink, Some(b"../a/../etc"))]);
        assert_eq!(validate_bytes(&bytes), Err(Refusal::Escape));
    }

    #[test]
    fn extract_refuses_a_planted_staging_symlink() {
        let base = std::env::temp_dir().join(format!("hostside-planted-stage-{}", std::process::id()));
        let stage = base.join("stage");
        let outside = base.join("outside");
        std::fs::create_dir_all(&stage).unwrap();
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("target"), b"untouched").unwrap();
        std::fs::set_permissions(outside.join("target"), std::fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&outside, stage.join("link")).unwrap();
        let user = (rustix::process::getuid().as_raw(), rustix::process::getgid().as_raw());
        for bytes in [
            tar_of(&[("link/target", b"", tar::EntryType::Directory, None)]),
            tar_of(&[("link/target", b"overwritten", tar::EntryType::Regular, None)]),
        ] {
            assert!(validate_bytes(&bytes).is_ok());
            assert!(extract(tar::Archive::new(bytes.as_slice()), &stage, user, false).is_err());
            assert_eq!(std::fs::read(outside.join("target")).unwrap(), b"untouched");
            assert_eq!(std::fs::metadata(outside.join("target")).unwrap().permissions().mode() & 0o777, 0o600);
        }
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn repeated_directories_are_merged_and_last_mode_wins() {
        let mut bytes = Vec::new();
        {
            let mut tar = tar::Builder::new(&mut bytes);
            for (path, mode, kind, data) in [
                ("./", 0o755, tar::EntryType::Directory, &b""[..]),
                ("./sub/", 0o000, tar::EntryType::Directory, &b""[..]),
                ("./sub/one", 0o644, tar::EntryType::Regular, &b"one"[..]),
                (".", 0o750, tar::EntryType::Directory, &b""[..]),
                ("./sub", 0o711, tar::EntryType::Directory, &b""[..]),
                ("./sub/two", 0o644, tar::EntryType::Regular, &b"two"[..]),
            ] {
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(kind);
                header.set_size(data.len() as u64);
                header.set_mode(mode);
                header.set_cksum();
                tar.append_data(&mut header, path, data).unwrap();
            }
            tar.finish().unwrap();
        }
        assert_eq!(validate_bytes(&bytes).unwrap(), Stats { files: 2, dirs: 4, symlinks: 0 });
        let stage = std::env::temp_dir().join(format!("hostside-repeated-dirs-{}", std::process::id()));
        std::fs::create_dir(&stage).unwrap();
        let user = (rustix::process::getuid().as_raw(), rustix::process::getgid().as_raw());
        extract(tar::Archive::new(bytes.as_slice()), &stage, user, false).unwrap();
        assert_eq!(std::fs::metadata(&stage).unwrap().permissions().mode() & 0o777, 0o750);
        assert_eq!(std::fs::metadata(stage.join("sub")).unwrap().permissions().mode() & 0o777, 0o711);
        assert_eq!(std::fs::read(stage.join("sub/one")).unwrap(), b"one");
        assert_eq!(std::fs::read(stage.join("sub/two")).unwrap(), b"two");
        std::fs::remove_dir_all(stage).unwrap();
        for (first, second) in [
            (tar::EntryType::Regular, tar::EntryType::Regular),
            (tar::EntryType::Regular, tar::EntryType::Directory),
            (tar::EntryType::Directory, tar::EntryType::Regular),
            (tar::EntryType::Symlink, tar::EntryType::Directory),
            (tar::EntryType::Directory, tar::EntryType::Symlink),
            (tar::EntryType::Symlink, tar::EntryType::Symlink),
        ] {
            let bytes = tar_of(&[("x", b"", first, Some(b"target")), ("./x", b"", second, Some(b"target"))]);
            assert_eq!(validate_bytes(&bytes), Err(Refusal::Escape), "{first:?}, {second:?}");
        }
    }

    #[test]
    fn sparse_tar_is_an_unsupported_entry() {
        let bytes = tar_of(&[("sparse", b"", tar::EntryType::new(b'S'), None)]);
        assert_eq!(validate_bytes(&bytes), Err(Refusal::Unsupported));
        let bytes = tar_of(&[
            ("ok", b"hello", tar::EntryType::Regular, None),
            ("sparse", b"", tar::EntryType::new(b'S'), None),
        ]);
        assert_eq!(validate_bytes(&bytes), Err(Refusal::Unsupported));
    }

    #[test]
    fn metadata_size_is_checked_before_payload_is_read() {
        for kind in *b"LKxg" {
            let mut header = tar::Header::new_gnu();
            header.set_size(64 * 1024 + 1);
            header.set_entry_type(tar::EntryType::new(kind));
            header.set_cksum();
            struct HeaderOnly<'a>(&'a [u8]);
            impl Read for HeaderOnly<'_> {
                fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                    assert!(!self.0.is_empty(), "metadata payload must not be read");
                    self.0.read(buf)
                }
            }
            assert_eq!(validate(tar::Archive::new(HeaderOnly(header.as_bytes())), false), Err(Refusal::BadTar), "type {kind}");
        }
    }

    #[test]
    fn metadata_cap_tracks_pax_size_override() {
        let pax = pax_record("size", "512");
        let data = vec![42; 512];
        let mut bytes = tar_of(&[("pax", &pax, tar::EntryType::XHeader, None), ("file", &data, tar::EntryType::Regular, None)]);
        // The local PAX size overrides this file header's zero size.
        let mut file_header = tar::Header::new_gnu();
        file_header.as_mut_bytes().copy_from_slice(&bytes[1024..1536]);
        file_header.set_size(0);
        file_header.set_cksum();
        bytes[1024..1536].copy_from_slice(file_header.as_bytes());
        bytes.truncate(bytes.len() - 1024);
        let mut large = tar::Header::new_gnu();
        large.set_size(65537);
        large.set_entry_type(tar::EntryType::GNULongName);
        large.set_cksum();
        bytes.extend_from_slice(large.as_bytes());
        assert_eq!(validate_bytes(&bytes), Err(Refusal::BadTar));
    }

    #[test]
    fn reserved_directory_only_at_workspace_root() {
        let bytes = tar_of(&[("./.sb/foo", b"x", tar::EntryType::Regular, None)]);
        assert_eq!(validate(tar::Archive::new(bytes.as_slice()), true), Err(Refusal::Escape));
        assert_eq!(validate(tar::Archive::new(bytes.as_slice()), false).unwrap().files, 1);
        let base = std::env::temp_dir().join(format!("hostside-reserved-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        let user = (rustix::process::getuid().as_raw(), rustix::process::getgid().as_raw());
        assert!(extract(tar::Archive::new(bytes.as_slice()), &base, user, true).is_err());
        assert!(!base.join(".sb").exists());
        extract(tar::Archive::new(bytes.as_slice()), &base, user, false).unwrap();
        assert_eq!(std::fs::read(base.join(".sb/foo")).unwrap(), b"x");
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn a_plain_tree_passes() {
        let bytes = tar_of(&[
            ("./", b"", tar::EntryType::Directory, None),
            ("./a", b"hello", tar::EntryType::Regular, None),
            ("./d/", b"", tar::EntryType::Directory, None),
            ("./d/b", b"x", tar::EntryType::Regular, None),
            ("./l", b"", tar::EntryType::Symlink, Some(b"d/b")),
        ]);
        assert_eq!(validate_bytes(&bytes).unwrap(), Stats { files: 2, dirs: 2, symlinks: 1 });
    }

    #[test]
    fn escapes_are_refused() {
        for path in ["../x", "/etc/x", "a/../../x", "d/../.."] {
            let bytes = tar_of(&[(path, b"", tar::EntryType::Regular, None)]);
            assert_eq!(validate_bytes(&bytes), Err(Refusal::Escape), "{path}");
        }
        let bytes = tar_of(&[("a", b"", tar::EntryType::Regular, None), ("a/b/../../c", b"", tar::EntryType::Regular, None)]);
        assert_eq!(validate_bytes(&bytes), Err(Refusal::Escape));
    }

    #[test]
    fn a_symlink_out_is_refused_and_one_in_is_not() {
        let out = tar_of(&[("l", b"", tar::EntryType::Symlink, Some(b"/etc"))]);
        assert_eq!(validate_bytes(&out), Err(Refusal::Escape));
        let out = tar_of(&[("d/l", b"", tar::EntryType::Symlink, Some(b"../../etc"))]);
        assert_eq!(validate_bytes(&out), Err(Refusal::Escape));
        let out = tar_of(&[("l", b"", tar::EntryType::Symlink, Some(b".."))]);
        assert_eq!(validate_bytes(&out), Err(Refusal::Escape));
        let inside = tar_of(&[("d/l", b"", tar::EntryType::Symlink, Some(b"../x"))]);
        assert_eq!(validate_bytes(&inside).unwrap().symlinks, 1);
    }

    #[test]
    fn what_is_not_taken() {
        let bytes = tar_of(&[("f", b"", tar::EntryType::Link, Some(b"a"))]);
        assert_eq!(validate_bytes(&bytes), Err(Refusal::Unsupported));
        let bytes = tar_of(&[("p", b"", tar::EntryType::Fifo, None)]);
        assert_eq!(validate_bytes(&bytes), Err(Refusal::Unsupported));
        let bytes = tar_of(&[("c", b"", tar::EntryType::Char, None)]);
        assert_eq!(validate_bytes(&bytes), Err(Refusal::Unsupported));
    }

    #[test]
    fn a_nameless_file_is_refused() {
        let bytes = tar_of(&[("./", b"x", tar::EntryType::Regular, None)]);
        assert_eq!(validate_bytes(&bytes), Err(Refusal::Escape));
    }

    #[test]
    fn not_a_tar() {
        assert_eq!(validate_bytes(b"not a tar at all, just bytes"), Err(Refusal::BadTar));
    }

    #[test]
    fn many_directory_modes_do_not_exhaust_descriptors() {
        const CHILD: &str = "HOSTSIDE_TAR_MANY_DIRS_CHILD";
        if std::env::var_os(CHILD).is_none() {
            // RLIMIT_NOFILE is process-wide. Isolate the limit from the other
            // concurrently running tests, and make the regression deterministic
            // even on hosts whose default limit is much larger than 1024.
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "tarput::tests::many_directory_modes_do_not_exhaust_descriptors"])
                .env(CHILD, "1")
                .output().unwrap();
            assert!(output.status.success(), "child failed: {}\n{}",
                String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
            return;
        }
        let mut limit = rustix::process::getrlimit(rustix::process::Resource::Nofile);
        limit.current = Some(limit.current.unwrap_or(128).min(128));
        rustix::process::setrlimit(rustix::process::Resource::Nofile, limit).unwrap();

        let mut bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut bytes);
            for i in 0..1150 {
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Directory);
                header.set_size(0);
                header.set_mode(if i % 2 == 0 { 0o700 } else { 0o750 });
                header.set_cksum();
                builder.append_data(&mut header, format!("dir-{i}"), io::empty()).unwrap();
            }
            for (path, mode) in [("parent", 0o400), ("parent/child", 0o711)] {
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Directory);
                header.set_size(0);
                header.set_mode(mode);
                header.set_cksum();
                builder.append_data(&mut header, path, io::empty()).unwrap();
            }
            builder.finish().unwrap();
        }
        let stage = std::env::temp_dir().join(format!("hostside-many-dirs-{}", std::process::id()));
        std::fs::create_dir(&stage).unwrap();
        let user = (rustix::process::getuid().as_raw(), rustix::process::getgid().as_raw());
        assert_eq!(extract(tar::Archive::new(bytes.as_slice()), &stage, user, false).unwrap().dirs, 1152);
        for i in 0..1150 {
            let mode = std::fs::metadata(stage.join(format!("dir-{i}"))).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, if i % 2 == 0 { 0o700 } else { 0o750 });
        }
        assert_eq!(std::fs::metadata(stage.join("parent")).unwrap().permissions().mode() & 0o777, 0o400);
        std::fs::set_permissions(stage.join("parent"), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(std::fs::metadata(stage.join("parent/child")).unwrap().permissions().mode() & 0o777, 0o711);
        std::fs::remove_dir_all(stage).unwrap();
    }

    #[test]
    fn extract_then_merge_into_a_tree() {
        let base = std::env::temp_dir().join(format!("hostside-agent-test-{}", std::process::id()));
        let work = base.join("work");
        let stage = base.join("stage");
        std::fs::create_dir_all(work.join("d/old")).unwrap();
        std::fs::write(work.join("d/old/keep"), b"kept").unwrap();
        std::fs::write(work.join("d/b"), b"old b").unwrap();
        std::fs::create_dir_all(&stage).unwrap();
        let bytes = tar_of(&[
            ("d/", b"", tar::EntryType::Directory, None),
            ("d/b", b"new b", tar::EntryType::Regular, None),
            ("d/new", b"n", tar::EntryType::Regular, None),
            ("top", b"t", tar::EntryType::Regular, None),
        ]);
        let me = (rustix::process::getuid().as_raw(), rustix::process::getgid().as_raw());
        let stats = extract(tar::Archive::new(bytes.as_slice()), &stage, me, false).unwrap();
        assert_eq!(stats.files, 3);
        merge(&stage, open(&work).unwrap()).unwrap();
        assert_eq!(std::fs::read(work.join("d/b")).unwrap(), b"new b");
        assert_eq!(std::fs::read(work.join("d/new")).unwrap(), b"n");
        assert_eq!(std::fs::read(work.join("d/old/keep")).unwrap(), b"kept");
        assert_eq!(std::fs::read(work.join("top")).unwrap(), b"t");
        assert!(!stage.exists());
        std::fs::remove_dir_all(base).unwrap();
    }

    fn open(path: &Path) -> io::Result<OwnedFd> {
        let dir = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC).open(path)?;
        Ok(OwnedFd::from(dir))
    }

    #[test]
    fn a_symlink_in_the_way_is_replaced_not_followed() {
        let base = std::env::temp_dir().join(format!("hostside-agent-test-{}-link", std::process::id()));
        let work = base.join("work");
        let stage = base.join("stage");
        let elsewhere = base.join("elsewhere");
        std::fs::create_dir_all(&work).unwrap();
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::create_dir_all(&stage).unwrap();
        std::os::unix::fs::symlink(&elsewhere, work.join("d")).unwrap();
        let bytes = tar_of(&[("d/", b"", tar::EntryType::Directory, None), ("d/x", b"x", tar::EntryType::Regular, None)]);
        let me = (rustix::process::getuid().as_raw(), rustix::process::getgid().as_raw());
        extract(tar::Archive::new(bytes.as_slice()), &stage, me, false).unwrap();
        merge(&stage, open(&work).unwrap()).unwrap();
        assert!(work.join("d/x").is_file());
        assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
        std::fs::remove_dir_all(base).unwrap();
    }

    /// A real `git archive` (HS-55), made by testdata/make-git-archive.sh: a pax global header
    /// first, with the commit id, then a pax `x` header for a name over 100 bytes, files, an
    /// executable, a directory and a symlink.
    const GIT_ARCHIVE: &[u8] = include_bytes!("../testdata/git-archive.tar");
    const LONG_NAME: &str =
        "dir/a-file-whose-own-name-is-over-a-hundred-bytes-so-that-ustar-cannot-split-it-and-git-writes-a-pax-x-header.txt";

    /// One pax record, "<len> <key>=<value>\n", its length counting itself.
    fn pax_record(key: &str, value: &str) -> Vec<u8> {
        let body = format!(" {key}={value}\n");
        let mut len = body.len() + 1;
        while format!("{len}").len() + body.len() != len {
            len += 1;
        }
        format!("{len}{body}").into_bytes()
    }

    #[test]
    fn a_git_archive_is_taken() {
        assert_eq!(validate_bytes(GIT_ARCHIVE).unwrap(), Stats { files: 3, dirs: 2, symlinks: 1 });
    }

    #[test]
    fn a_git_archive_unpacks_as_its_tree_and_nothing_else() {
        let base = std::env::temp_dir().join(format!("hostside-agent-test-{}-git", std::process::id()));
        let work = base.join("work");
        let stage = base.join("stage");
        std::fs::create_dir_all(&work).unwrap();
        std::fs::create_dir_all(&stage).unwrap();
        let me = (rustix::process::getuid().as_raw(), rustix::process::getgid().as_raw());
        let stats = extract(tar::Archive::new(GIT_ARCHIVE), &stage, me, false).unwrap();
        assert_eq!(stats, Stats { files: 3, dirs: 2, symlinks: 1 });
        merge(&stage, open(&work).unwrap()).unwrap();
        assert_eq!(std::fs::read(work.join("README")).unwrap(), b"hello\n");
        assert_eq!(std::fs::read(work.join(LONG_NAME)).unwrap(), b"deep\n");
        let run = std::fs::metadata(work.join("bin/run.sh")).unwrap();
        assert_eq!(run.permissions().mode() & 0o111, 0o111, "the executable bit is kept");
        assert_eq!(std::fs::read_link(work.join("link")).unwrap(), Path::new("README"));
        let mut names: Vec<String> = std::fs::read_dir(&work)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, ["README", "bin", "dir", "link"], "no pax_global_header or PaxHeader file");
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn a_global_headers_keywords_are_not_applied() {
        // A `g` header that names a path outside, a link target and a size, before an entry and
        // between two: passed over, and each entry is written at its own header's path, with its
        // own target and its own bytes.
        for (out, lands) in [("../escaped", None), ("/tmp/hostside-agent-test-escaped", Some("/tmp/hostside-agent-test-escaped"))] {
            let mut g = pax_record("path", out);
            g.extend(pax_record("linkpath", "/etc"));
            g.extend(pax_record("size", "0"));
            let bytes = tar_of(&[
                ("pax_global_header", &g, tar::EntryType::XGlobalHeader, None),
                ("a", b"a", tar::EntryType::Regular, None),
                ("pax_global_header", &g, tar::EntryType::XGlobalHeader, None),
                ("l", b"", tar::EntryType::Symlink, Some(b"a")),
                ("b", b"b", tar::EntryType::Regular, None),
            ]);
            assert_eq!(validate_bytes(&bytes).unwrap(), Stats { files: 2, dirs: 0, symlinks: 1 }, "{out}");
            let base = std::env::temp_dir().join(format!("hostside-agent-test-{}-g", std::process::id()));
            let stage = base.join("stage");
            std::fs::create_dir_all(&stage).unwrap();
            let me = (rustix::process::getuid().as_raw(), rustix::process::getgid().as_raw());
            extract(tar::Archive::new(bytes.as_slice()), &stage, me, false).unwrap();
            let mut names: Vec<String> = std::fs::read_dir(&stage)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            assert_eq!(names, ["a", "b", "l"], "{out}");
            assert_eq!(std::fs::read(stage.join("a")).unwrap(), b"a", "{out}");
            assert_eq!(std::fs::read(stage.join("b")).unwrap(), b"b", "{out}");
            assert_eq!(std::fs::read_link(stage.join("l")).unwrap(), Path::new("a"), "{out}");
            // Where an applied `path` would have put a file: `..` from the stage, or the absolute path.
            assert!(!base.join("escaped").exists(), "{out}");
            if let Some(abs) = lands {
                assert!(!Path::new(abs).exists(), "{out}");
            }
            std::fs::remove_dir_all(base).unwrap();
        }
        // A `g` header does not make an entry after it acceptable: a bad one is still refused.
        let g = pax_record("comment", "0d4809f098aba14b4acc3590c997d441957734c2");
        let bytes = tar_of(&[
            ("pax_global_header", &g, tar::EntryType::XGlobalHeader, None),
            ("../x", b"", tar::EntryType::Regular, None),
        ]);
        assert_eq!(validate_bytes(&bytes), Err(Refusal::Escape));
        let bytes = tar_of(&[
            ("pax_global_header", &g, tar::EntryType::XGlobalHeader, None),
            ("p", b"", tar::EntryType::Fifo, None),
        ]);
        assert_eq!(validate_bytes(&bytes), Err(Refusal::Unsupported));
    }

    #[test]
    fn depths() {
        assert_eq!(components(Path::new("./a/b")), Some(2));
        assert_eq!(components(Path::new("a/../b")), None);
        assert_eq!(components(Path::new("..")), None);
        assert_eq!(components(Path::new("/a")), None);
        assert_eq!(components(Path::new("a/../../a")), None);
        assert_eq!(components(Path::new(".")), Some(0));
        assert!(!climbs(Path::new("d/b"), 0));
        assert!(!climbs(Path::new("../x"), 1));
        assert!(climbs(Path::new("../x"), 0));
        assert!(!climbs(Path::new("a/../../x"), 1)); // it is x, at the root
        assert!(climbs(Path::new("/x"), 3));
        assert!(!climbs(Path::new("../../.."), 3));
        assert!(climbs(Path::new("../../../.."), 3));
    }
}
