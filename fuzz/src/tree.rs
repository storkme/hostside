//! A tree a target made, walked by directory descriptors: a path in it may be longer than the
//! kernel takes (PATH_MAX, 4096 bytes), and a directory may have been given no mode at all.

use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;

/// One entry, by its name in its directory, which is open.
struct Entry<'a> {
    dir: BorrowedFd<'a>,
    name: &'a CStr,
    stat: &'a Stat,
}

impl Entry<'_> {
    fn kind(&self) -> FileType {
        FileType::from_raw_mode(self.stat.st_mode)
    }

    fn is_dir(&self) -> bool {
        self.kind() == FileType::Directory
    }

    /// For a directory only: of a link, this would change what it leads to.
    fn chmod(&self, mode: u32) {
        assert!(self.is_dir());
        rustix::fs::chmodat(self.dir, self.name, Mode::from_raw_mode(mode), AtFlags::empty()).expect("a directory's mode set");
    }
}

fn id(stat: &Stat) -> (u64, u64) {
    (stat.st_dev, stat.st_ino)
}

fn open(dir: impl AsFd, name: &CStr) -> OwnedFd {
    let how = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    rustix::fs::openat(dir, name, how, Mode::empty()).expect("a directory opened")
}

fn names(dir: &OwnedFd) -> Vec<CString> {
    Dir::read_from(dir)
        .expect("a directory read")
        .map(|e| e.expect("an entry").file_name().to_owned())
        .filter(|n| !matches!(n.to_bytes(), b"." | b".."))
        .collect()
}

/// Walks `root` and all under it, and follows no link. `before` sees each entry, a directory
/// before what is in it, and must leave a directory open to its owner; `after` sees each entry
/// when all in it has been seen, with the `stat` that `before` had. One descriptor is open
/// however deep the tree. False if there is no `root`.
fn walk(root: &Path, mut before: impl FnMut(&Entry), mut after: impl FnMut(&Entry)) -> bool {
    /// A directory on the way down: its name and `stat`, and the names in it still to see.
    struct Level {
        name: CString,
        stat: Stat,
        left: Vec<CString>,
    }
    let name = CString::new(root.file_name().expect("a root with a name").as_bytes()).expect("a name");
    let mut at = match rustix::fs::open(root.parent().expect("a root in a directory"), OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return false,
        Err(e) => panic!("the directory of {root:?}: {e}"),
    };
    let above = id(&rustix::fs::fstat(&at).expect("a directory's stat"));
    let mut levels: Vec<Level> = Vec::new();
    let mut next = Some(name);
    loop {
        if let Some(name) = next.take() {
            let stat = match rustix::fs::statat(&at, &name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => stat,
                Err(Errno::NOENT) if levels.is_empty() => return false,
                Err(e) => panic!("{name:?}, {} deep in {root:?}: {e}", levels.len()),
            };
            let entry = Entry { dir: at.as_fd(), name: &name, stat: &stat };
            before(&entry);
            if entry.is_dir() {
                at = open(&at, &name);
                let left = names(&at);
                levels.push(Level { name, stat, left });
            } else {
                after(&entry);
            }
        }
        let Some(level) = levels.last_mut() else { return true };
        next = level.left.pop();
        if next.is_none() {
            let done = levels.pop().expect("a level");
            at = rustix::fs::openat(&at, c"..", OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty()).expect("the directory above");
            let is = id(&rustix::fs::fstat(&at).expect("a directory's stat"));
            assert_eq!(is, levels.last().map_or(above, |l| id(&l.stat)), "the walk came back to where it was");
            after(&Entry { dir: at.as_fd(), name: &done.name, stat: &done.stat });
        }
    }
}

/// Removes a tree, whatever modes the target gave its directories and however deep it is.
/// Follows no link. That there is no such tree is no fault; anything else is.
pub fn wipe(root: &Path) {
    walk(
        root,
        |e| {
            if e.is_dir() {
                e.chmod(0o700);
            }
        },
        |e| {
            let how = if e.is_dir() { AtFlags::REMOVEDIR } else { AtFlags::empty() };
            rustix::fs::unlinkat(e.dir, e.name, how).expect("a scratch entry removed");
        },
    );
}

/// No link in the tree leads out of it, as the kernel follows it, at any depth and in a
/// directory of any mode; and no file in it has a name outside. A link that leads nowhere
/// passes. The modes are as they were afterwards.
///
/// Where a link leads is asked by inode: a path that deep has no name the kernel would tell.
pub fn stays(root: &Path) {
    // Every directory is opened first, for a link may lead through one that its owner shut.
    let mut inside = HashSet::new();
    let mut shut = HashMap::new();
    let mut files = HashMap::new();
    let there = walk(
        root,
        |e| {
            inside.insert(id(e.stat));
            if !e.is_dir() {
                files.entry(id(e.stat)).or_insert((e.stat.st_nlink as u64, 0)).1 += 1;
            } else if e.stat.st_mode & 0o700 != 0o700 {
                shut.insert(id(e.stat), e.stat.st_mode & 0o7777);
                e.chmod(e.stat.st_mode & 0o7777 | 0o700);
            }
        },
        |_| {},
    );
    assert!(there, "no tree at {root:?}");
    for (file, (has, seen)) in files {
        assert_eq!(has, seen, "names of the file {file:?}, and those of them in the tree");
    }
    walk(
        root,
        |e| {
            if e.kind() != FileType::Symlink {
                return;
            }
            let text = || rustix::fs::readlinkat(e.dir, e.name, Vec::new());
            match rustix::fs::statat(e.dir, e.name, AtFlags::empty()) {
                Ok(to) => assert!(inside.contains(&id(&to)), "the link {:?} to {:?} leads out", e.name, text()),
                Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP | Errno::NAMETOOLONG) => {}
                // All in the tree is open: what is shut is outside.
                Err(why) => panic!("the link {:?} to {:?} leads out: {why}", e.name, text()),
            }
        },
        |_| {},
    );
    if !shut.is_empty() {
        walk(root, |_| {}, |e| {
            if let Some(mode) = shut.get(&id(e.stat)).filter(|_| e.is_dir()) {
                e.chmod(*mode);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::panic::catch_unwind;
    use std::path::PathBuf;

    /// A scratch directory with a file outside the tree `t`, which goes `levels` down by names
    /// of 200 bytes. The deepest directory's descriptor.
    fn deep(what: &str, levels: usize) -> (PathBuf, OwnedFd) {
        let base = crate::scratch(what);
        std::fs::write(base.join("out"), b"untouched").unwrap();
        std::fs::create_dir(base.join("t")).unwrap();
        let mut at = OwnedFd::from(std::fs::File::open(base.join("t")).unwrap());
        let name = CString::new([b'n'; 200]).unwrap();
        for _ in 0..levels {
            rustix::fs::mkdirat(&at, &name, Mode::from_raw_mode(0o755)).unwrap();
            at = open(&at, &name);
        }
        (base, at)
    }

    fn up(levels: usize, then: &str) -> String {
        "../".repeat(levels) + then
    }

    fn caught(base: &Path) -> bool {
        catch_unwind(|| stays(&base.join("t"))).is_err()
    }

    // 30 levels are 6000 bytes of path, and 20 are 4000: with /dev/shm, on both sides of PATH_MAX.
    #[test]
    fn a_link_out_is_caught_at_any_depth() {
        for levels in [0, 1, 20, 21, 30, 300] {
            let (base, at) = deep("out", levels);
            rustix::fs::symlinkat("nowhere", &at, "gone").unwrap();
            rustix::fs::symlinkat(".", &at, "here").unwrap();
            rustix::fs::symlinkat(up(levels, "."), &at, "top").unwrap();
            assert!(!caught(&base), "{levels}: no link out");
            rustix::fs::symlinkat(up(levels + 1, "out"), &at, "bad").unwrap();
            assert!(caught(&base), "{levels}: a link out");
            wipe(&base);
            assert!(!base.exists());
        }
    }

    #[test]
    fn a_shut_directory_hides_no_link_and_stays_shut() {
        let (base, at) = deep("shut", 30);
        rustix::fs::mkdirat(&at, "shut", Mode::from_raw_mode(0o755)).unwrap();
        rustix::fs::mkdirat(&at, "shut/in", Mode::from_raw_mode(0o755)).unwrap();
        rustix::fs::chmodat(&at, "shut", Mode::empty(), AtFlags::empty()).unwrap();
        assert!(!caught(&base));
        let mode = rustix::fs::statat(&at, "shut", AtFlags::empty()).unwrap().st_mode;
        assert_eq!(mode & 0o7777, 0);
        // Through the shut directory, by a link beside it.
        rustix::fs::symlinkat(format!("shut/in/{}", up(33, "out")), &at, "bad").unwrap();
        assert!(caught(&base), "a link out through it");
        rustix::fs::unlinkat(&at, "bad", AtFlags::empty()).unwrap();
        // And one in it.
        rustix::fs::chmodat(&at, "shut", Mode::from_raw_mode(0o700), AtFlags::empty()).unwrap();
        rustix::fs::symlinkat("/", &at, "shut/bad").unwrap();
        rustix::fs::chmodat(&at, "shut", Mode::empty(), AtFlags::empty()).unwrap();
        assert!(caught(&base), "a link out in it");
        rustix::fs::chmodat(&at, "shut", Mode::empty(), AtFlags::empty()).unwrap();
        wipe(&base);
        assert!(!base.exists());
    }

    #[test]
    fn a_file_named_outside_too_is_caught() {
        let (base, at) = deep("hard", 30);
        rustix::fs::linkat(rustix::fs::CWD, base.join("out"), &at, "bad", AtFlags::empty()).unwrap();
        assert!(caught(&base));
        wipe(&base);
    }

    #[test]
    fn wipe_follows_no_link_and_is_silent_on_nothing_alone() {
        let (base, at) = deep("wipe", 30);
        let kept = crate::scratch("kept");
        std::fs::write(kept.join("file"), b"untouched").unwrap();
        std::fs::set_permissions(&kept, PermissionsExt::from_mode(0o750)).unwrap();
        let before = crate::picture(&kept);
        rustix::fs::symlinkat(&kept, &at, "link").unwrap();
        symlink(&kept, base.join("t/link")).unwrap();
        wipe(&base);
        assert!(!base.exists());
        assert_eq!(crate::picture(&kept), before);

        wipe(&base);
        wipe(&base.join("not/there"));
        assert!(catch_unwind(|| wipe(&kept.join("file/under"))).is_err(), "not a directory");
        wipe(&kept);
    }
}
