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
//!    symlink of the sandbox's own can be walked: `tar`'s own checks are a
//!    second wall. Every path written is the sandbox user's, with the
//!    entry's mode and nothing above `0777`.
//! 3. **The move**: each top-level entry of the staging tree is renamed
//!    into the destination, descending where both are directories, so a
//!    tree already there is merged with, not replaced.
//!
//! The destination itself is made one component at a time from `/work`,
//! and a component that exists must be a directory and not a symlink.

use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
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

/// Pass 1: every entry, judged.
pub fn validate<R: Read>(archive: &mut tar::Archive<R>) -> Result<Stats, Refusal> {
    let mut stats = Stats::default();
    let entries = archive.entries().map_err(|_| Refusal::BadTar)?;
    for entry in entries {
        let entry = entry.map_err(|_| Refusal::BadTar)?;
        if passed_over(&entry) {
            continue;
        }
        check_entry(&entry, &mut stats)?;
    }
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
    archive: &mut tar::Archive<R>,
    stage: &Path,
    user: (u32, u32),
) -> io::Result<Stats> {
    archive.set_preserve_permissions(false);
    archive.set_preserve_ownerships(false);
    archive.set_unpack_xattrs(false);
    archive.set_overwrite(true);
    let mut stats = Stats::default();
    let mut dir_modes = Vec::new();
    let entries = archive.entries()?;
    for entry in entries {
        let mut entry = entry?;
        if passed_over(&entry) {
            continue;
        }
        check_entry(&entry, &mut stats).map_err(|r| io_other(format!("{r:?}")))?;
        // A name the filesystem cannot hold is told here, for a directory as for a file: the
        // tar crate's own unpack of a directory does not keep the errno.
        if too_long(&entry.path_bytes()) {
            return Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG));
        }
        // The error is kept as it is, its errno with it: what an upload's own bytes caused (a
        // name too long, a file where a directory goes) is told from a fault by it.
        let written = entry.unpack_in(stage)?;
        if !written {
            return Err(io_other("an entry tar would not unpack"));
        }
        let rel_bytes = entry.path_bytes();
        let rel = Path::new(std::ffi::OsStr::from_bytes(&rel_bytes));
        let path = joined(stage, rel);
        let kind = entry.header().entry_type();
        let mode = entry.header().mode().unwrap_or(0o644) & 0o777;
        // Ownership first, then the mode: chown clears what chmod sets.
        std::os::unix::fs::lchown(&path, Some(user.0), Some(user.1))?;
        if kind.is_dir() {
            // A directory's mode waits for its contents, as tar's does.
            dir_modes.push((path, mode));
        } else if !kind.is_symlink() {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;
        }
    }
    for (path, mode) in dir_modes.into_iter().rev() {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;
    }
    Ok(stats)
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

fn joined(base: &Path, rel: &Path) -> PathBuf {
    let mut p = base.to_path_buf();
    for c in rel.components() {
        if let Component::Normal(s) = c {
            p.push(s);
        }
    }
    p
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
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| io_other("a NUL"))?;
    let fd = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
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
    crate::files::open_beneath(dir.as_raw_fd(), name, libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC, 0)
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
        validate(&mut tar::Archive::new(bytes))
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
        let me = (unsafe { libc::getuid() }, unsafe { libc::getgid() });
        let stats = extract(&mut tar::Archive::new(bytes.as_slice()), &stage, me).unwrap();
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
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        let fd = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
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
        let me = (unsafe { libc::getuid() }, unsafe { libc::getgid() });
        extract(&mut tar::Archive::new(bytes.as_slice()), &stage, me).unwrap();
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
        let me = (unsafe { libc::getuid() }, unsafe { libc::getgid() });
        let stats = extract(&mut tar::Archive::new(GIT_ARCHIVE), &stage, me).unwrap();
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
            let me = (unsafe { libc::getuid() }, unsafe { libc::getgid() });
            extract(&mut tar::Archive::new(bytes.as_slice()), &stage, me).unwrap();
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
