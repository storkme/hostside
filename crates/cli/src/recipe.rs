//! A recipe directory (docs/recipes.md): `recipe.toml`'s parser, the directory's checks, the
//! digest that names it, the upload's tar.gz and the bodies it makes. Nothing here talks to the
//! broker; the one I/O is the directory's read, which makes every file's bytes once, so that the
//! digest and the upload come from the same read.

mod include;
pub use include::{checkout_top, Source};

use crate::display::{escape_display, escaped_path, quoted};
use crate::units::{parse_duration_ms, parse_mib};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::fs;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// An environment's name as the broker accepts one (`^[a-z0-9][a-z0-9-]{0,39}$`).
pub fn is_environment_name(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=40).contains(&b.len()) && b[0] != b'-' && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// The recipe's key, and the request field, for a client's own host names (SPEC.md, *A client's
/// own names*). The broker has the same word in one constant; a rename is this line and its.
pub const ALLOW_KEY: &str = "allow";

/// The most profiles one list may name (the broker's `PROFILES_MAX`).
const PROFILES_MAX: usize = 8;

/// What a recipe names under `profile` (one name) or `profiles` (a list). A list of one is still
/// a list: it is sent as `profiles`, as written. How many names, which twice and which may stand
/// alone are the broker's to judge.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Profiles {
    names: Vec<String>,
    list: bool,
}

impl Profiles {
    pub fn list(names: Vec<String>) -> Self {
        Profiles { names, list: true }
    }
    /// The names, in the order the recipe gives them.
    pub fn names(&self) -> &[String] {
        &self.names
    }
    /// No profile named: a recipe that states `allow` alone.
    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }
    /// The key the recipe wrote them under, and the key they are sent under.
    pub fn key(&self) -> &'static str {
        if self.list {
            "profiles"
        } else {
            "profile"
        }
    }
    fn value(&self) -> Value {
        if self.list {
            json!(self.names)
        } else {
            json!(self.names.first())
        }
    }
}

impl From<&str> for Profiles {
    fn from(s: &str) -> Self {
        Profiles { names: vec![s.to_string()], list: false }
    }
}

impl From<String> for Profiles {
    fn from(s: String) -> Self {
        Profiles { names: vec![s], list: false }
    }
}

/// The build's own keys of `recipe.toml`.
#[derive(Debug, Clone, PartialEq)]
pub struct Recipe {
    /// `name`: the environment's name when a command is not given one.
    pub name: Option<String>,
    /// `include`: path patterns of files of the source directory, as written.
    pub include: Vec<String>,
    pub setup: String,
    /// The build's profiles; empty when the recipe states `allow` alone.
    pub profile: Profiles,
    /// The build's own host names (`allow`, HS-158), as written; empty when it lists none.
    pub allow: Vec<String>,
    pub grant_set: Option<String>,
    /// `grants` at the top level: the names the build needs (proposal 0016, `R-93`); one choice
    /// with `grant_set`.
    pub grants: Option<Vec<String>>,
    /// `[describe]`: a line for a name the recipe asks for (`R-94`), as written.
    pub describe: std::collections::BTreeMap<String, String>,
    pub from: Option<String>,
    pub vcpus: Option<u64>,
    /// A size: the recipe's own string, and MiB.
    pub mem: Option<(String, u64)>,
    pub disk: Option<(String, u64)>,
    /// A duration: the recipe's own string, and ms.
    pub timeout: Option<(String, u64)>,
    /// `killed_first = true`: the build's sandbox is the first the host's OOM killer takes
    /// (HS-360), sent as `"killed_first": true`. Not a default of `[sandbox]`: an environment
    /// keeps none.
    pub killed_first: bool,
    pub keep_failed_ms: u64,
    pub sandbox: Defaults,
}

/// `[sandbox]`: the defaults of the sandboxes made from the environment.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Defaults {
    pub profile: Option<Profiles>,
    /// `[sandbox] allow`: the environment's default host names, as written; `None` when absent.
    pub allow: Option<Vec<String>>,
    pub grants: Option<Vec<String>>,
    /// `[sandbox] wants`: names granted where someone supplies them, left out where nobody does
    /// (proposal 0016, `R-93`).
    pub wants: Option<Vec<String>>,
    pub grant_set: Option<String>,
    pub vcpus: Option<u64>,
    pub mem: Option<(String, u64)>,
    pub timeout: Option<(String, u64)>,
    pub keep: Keep,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub enum Keep {
    /// `keep` not written: the environment has no keeping default.
    #[default]
    Absent,
    /// `keep = false`: sandboxes made from the environment are not kept, unless a create says so.
    No,
    Yes,
    /// The recipe's own string, and ms.
    For(String, u64),
}

/// One entry of the directory: `kind` is `b'f'`, `b'd'` or `b'l'`; `mode` the nine permission
/// bits (0 for a symlink); `path` relative, its parts joined by `/`; `content` a file's bytes or
/// a symlink's target. `mtime` is the walk's, for the upload; the digest does not take it.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub kind: u8,
    pub mode: u16,
    pub path: Vec<u8>,
    pub content: Vec<u8>,
    pub mtime: u64,
}

pub fn hex(d: &[u8; 32]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

/// What the directory read makes: the digest, the upload's tar.gz and the entries (a file's
/// `content` is empty here: its bytes went into the hash and the archive as they were read).
#[derive(Debug, Clone)]
pub struct Packed {
    pub digest: [u8; 32],
    pub tar_gz: Vec<u8>,
    pub entries: Vec<Entry>,
    /// The files `include` put under `deps/`, as `deps/<path>`, in the digest's order.
    pub included: Vec<String>,
}

/// Reads the recipe in `dir` for the environment `name`: every problem of the directory and of
/// `recipe.toml` as one line each, without `hostside: `, or the recipe and what was packed, in
/// the digest's order. Each file is read once, in pieces, into the hash and the archive
/// together, so memory is the packed size.
pub fn read(dir: &Path, name: &str) -> Result<(Recipe, Packed), Vec<String>> {
    read_with(dir, name, &|_| {})
}

/// [`read`] that stops when `cancel` is set: the flag is looked at at every entry of the walk
/// and at every piece of a file (8 KiB at most), so a read of a huge file ends within one
/// piece's time. `None` when it was cancelled, whatever it had found.
pub fn read_cancellable(dir: &Path, name: &str, source: Option<Source<'_>>, cancel: &Arc<AtomicBool>) -> Option<Result<(Recipe, Packed), Vec<String>>> {
    let flag = cancel.clone();
    let r = read_listing_from(dir, name, source, &|_| {}, &move |fd| list(fd, &flag), cancel);
    (!cancel.load(Ordering::Relaxed)).then_some(r)
}

/// [`read`], with `between` called with a file's path after the walk has met it and before it
/// is opened (a test changes it there).
pub fn read_with(dir: &Path, name: &str, between: &dyn Fn(&Path)) -> Result<(Recipe, Packed), Vec<String>> {
    let flag = Arc::new(AtomicBool::new(false));
    let seen = flag.clone();
    read_listing_with(dir, name, between, &move |fd| list(fd, &seen), &flag)
}

/// [`read_with`], with the directory listing a seam: a test makes one fail.
fn read_listing_with(dir: &Path, name: &str, between: &dyn Fn(&Path), lister: &Lister, cancel: &Arc<AtomicBool>) -> Result<(Recipe, Packed), Vec<String>> {
    read_listing_from(dir, name, None, between, lister, cancel)
}

/// [`read_listing_with`], with the source directory `--source` gave (`None`: the checkout that
/// holds `dir`, when the recipe has an `include`).
fn read_listing_from(dir: &Path, name: &str, source: Option<Source<'_>>, between: &dyn Fn(&Path), lister: &Lister, cancel: &Arc<AtomicBool>) -> Result<(Recipe, Packed), Vec<String>> {
    // Every line is already one physical line: each path and name in it is escaped where it is
    // put in (`escaped_path` for one, `escape_display` for a word from recipe.toml), so the line
    // is printed as it comes and nothing is escaped a second time.
    read_lines(dir, name, source, between, lister, cancel)
}


fn read_lines(dir: &Path, name: &str, source: Option<Source<'_>>, between: &dyn Fn(&Path), lister: &Lister, cancel: &Arc<AtomicBool>) -> Result<(Recipe, Packed), Vec<String>> {
    let mut t = tree(dir, source, between, lister, cancel)?;
    let toml_node = t.nodes.iter().find(|e| e.path == b"recipe.toml");
    let recipe = match toml_node {
        Some(e) if e.kind == b'f' => match t.toml.take().map(String::from_utf8) {
            Some(Ok(text)) => match parse(&text, name, &t.nodes, &t.unread) {
                Ok(r) => {
                    // The `include` that was acted on came from a first look at recipe.toml; the
                    // one that is hashed and uploaded is this one. They are the same file unless
                    // it changed between the two reads.
                    if r.include != t.peeked {
                        t.problems.push("recipe.toml: changed while it was read; build again".into());
                        None
                    } else {
                        Some(r)
                    }
                }
                Err(mut p) => {
                    t.problems.append(&mut p);
                    None
                }
            },
            Some(Err(_)) => {
                t.problems.push("recipe.toml: not UTF-8 text".into());
                None
            }
            // Unread: its own problem is already said.
            None => None,
        },
        _ => {
            t.problems.push(format!("{}: not a regular file of the directory", display(&t.shown, Path::new("recipe.toml"))));
            None
        }
    };
    match (recipe, t.problems.is_empty()) {
        (Some(r), true) => match t.sink.finish(t.nodes) {
            Ok(mut p) => {
                p.included = t.included;
                Ok((r, p))
            }
            Err(e) => Err(vec![e]),
        },
        _ => Err(t.problems),
    }
}

/// The directory walked and every file read once: what `recipe.toml` is parsed from.
struct Tree {
    shown: String,
    nodes: Vec<Entry>,
    sink: Sink,
    toml: Option<Vec<u8>>,
    problems: Vec<String>,
    unread: Vec<Vec<u8>>,
    /// The `include` patterns of the first look at `recipe.toml`, as written.
    peeked: Vec<String>,
    /// The files put under `deps/`, as `deps/<path>` in the digest's order.
    included: Vec<String>,
}

type Lister = dyn Fn(RawFd) -> std::io::Result<Vec<Vec<u8>>>;

fn tree(dir: &Path, source: Option<Source<'_>>, between: &dyn Fn(&Path), lister: &Lister, cancel: &Arc<AtomicBool>) -> Result<Tree, Vec<String>> {
    let mut shown = escaped_path(dir);
    while shown.len() > 1 && shown.ends_with('/') {
        shown.pop();
    }
    // The directory is opened without following a symbolic link anywhere on its path.
    let root = open_physical(dir, &shown).map_err(|line| vec![line])?;
    // Each line is kept with its place in the walk (its order of meeting), so that the lines of
    // reading a file come where the walk met the file.
    let mut found: Vec<(usize, String)> = Vec::new();
    let mut unread = Vec::new();
    let mut seqs = std::collections::HashMap::new();
    let (mut nodes, root_failed) = walk(&root, &shown, &mut found, &mut seqs, lister, cancel);
    // `DIR` opened but its own listing failed: that is the one line, as for a `DIR` that did not open.
    if root_failed {
        return Err(found.into_iter().map(|(_, l)| l).collect());
    }
    nodes.sort_by(|a, b| a.path.cmp(&b.path));
    // The files `include` names, from the source directory, as entries under `deps/`.
    let first_look = include::peek(&root);
    let inc = include::phase(dir, &root, &shown, source, &first_look, &nodes, lister, cancel);
    let peeked = first_look.patterns;
    let (mut included, mut inc_src) = (Vec::new(), std::collections::HashMap::new());
    let mut source_root = None;
    match inc {
        Ok(Some(f)) => {
            nodes.extend(f.entries);
            nodes.sort_by(|a, b| a.path.cmp(&b.path));
            included = f.files;
            inc_src = f.src;
            source_root = Some((f.root, f.shown));
        }
        Ok(None) => {}
        Err(lines) => found.extend(lines.into_iter().map(|l| (usize::MAX - 1, l))),
    }
    let mut sink = Sink::new().map_err(|e| vec![e])?;
    sink.cancel = cancel.clone();
    let mut toml: Option<Vec<u8>> = None;
    for n in nodes.iter_mut() {
        // Cancelled: the caller drops whatever this returns.
        if cancel.load(Ordering::Relaxed) {
            return Err(vec![]);
        }
        let from_source = inc_src.get(&n.path).cloned();
        let at = match (&from_source, &source_root) {
            (Some(src), Some((_, sshown))) => display(sshown, Path::new(OsStr::from_bytes(src))),
            _ => display(&shown, Path::new(OsStr::from_bytes(&n.path))),
        };
        let seq = seqs.get(&n.path).copied().unwrap_or(usize::MAX);
        match n.kind {
            b'f' => {
                let keep = (n.path == b"recipe.toml").then_some(&mut toml);
                let res = match (&from_source, &source_root) {
                    (Some(src), Some((sroot, sshown))) => {
                        between(&Path::new(sshown).join(OsStr::from_bytes(src)));
                        sink.file_at(sroot, src, n, keep, true)
                    }
                    _ => {
                        between(&dir.join(OsStr::from_bytes(&n.path)));
                        let open = n.path.clone();
                        sink.file_at(&root, &open, n, keep, false)
                    }
                };
                if let Err(why) = res {
                    found.push((seq, format!("{at}: {why}")));
                    unread.push(n.path.clone());
                }
            }
            _ => {
                if let Err(why) = sink.try_other(n) {
                    found.push((seq, format!("{at}: {why}")));
                }
            }
        }
    }
    found.sort_by_key(|(seq, _)| *seq);
    let problems = found.into_iter().map(|(_, l)| l).collect();
    Ok(Tree { shown, nodes, sink, toml, problems, unread, peeked, included })
}

/// Where a recipe.toml too big to be one stops being read into memory.
const TOML_MAX: usize = 1 << 20;

// --- the walk: by descriptors, never through a symlink, no recursion ---

fn cstr(b: &[u8]) -> std::io::Result<std::ffi::CString> {
    std::ffi::CString::new(b).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))
}

/// `openat(dir, name, flags)`: a name that is one path component, never followed if it is a link.
fn open_at(dir: RawFd, name: &[u8], flags: i32) -> std::io::Result<OwnedFd> {
    let c = cstr(name)?;
    let fd = unsafe { libc::openat(dir, c.as_ptr(), flags | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if fd < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

/// `rel` (parts joined by `/`) under `root`: each directory opened with `O_NOFOLLOW |
/// O_DIRECTORY` from the one before, so a part that became a link is an error and not a way out.
fn open_rel(root: RawFd, rel: &[u8], last: i32) -> std::io::Result<OwnedFd> {
    let parts: Vec<&[u8]> = rel.split(|b| *b == b'/').collect();
    let mut cur: Option<OwnedFd> = None;
    for (i, p) in parts.iter().enumerate() {
        let from = cur.as_ref().map_or(root, |f| f.as_raw_fd());
        let flags = if i + 1 == parts.len() { last } else { libc::O_RDONLY | libc::O_DIRECTORY };
        cur = Some(open_at(from, p, flags)?);
    }
    cur.ok_or_else(|| std::io::Error::from_raw_os_error(libc::EINVAL))
}

fn fstat(fd: RawFd) -> std::io::Result<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(st)
    }
}

fn lstat_at(dir: RawFd, name: &[u8]) -> std::io::Result<libc::stat> {
    let c = cstr(name)?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatat(dir, c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(st)
    }
}

fn readlink_at(dir: RawFd, name: &[u8]) -> std::io::Result<Vec<u8>> {
    let c = cstr(name)?;
    let mut buf = vec![0u8; 4096];
    loop {
        let n = unsafe { libc::readlinkat(dir, c.as_ptr(), buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if (n as usize) < buf.len() {
            buf.truncate(n as usize);
            return Ok(buf);
        }
        let more = buf.len() * 2;
        buf.resize(more, 0);
    }
}

/// The calling thread's `errno`: glibc/musl call it `__errno_location`, macOS `__error`.
#[cfg(target_os = "linux")]
unsafe fn errno_ptr() -> *mut libc::c_int {
    unsafe { libc::__errno_location() }
}
#[cfg(target_os = "macos")]
unsafe fn errno_ptr() -> *mut libc::c_int {
    unsafe { libc::__error() }
}

/// The names in an open directory, read through a duplicate of `dir` (the one `closedir` closes,
/// so `dir` stays open; the duplicate shares `dir`'s read offset, which is fine because each
/// directory is listed once); an error part-way is an error, not a shorter list.
///
/// `cancel` is looked at at every entry: a flag set ends the listing with an error.
fn list(dir: RawFd, cancel: &AtomicBool) -> std::io::Result<Vec<Vec<u8>>> {
    let dup = unsafe { libc::fcntl(dir, libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let d = unsafe { libc::fdopendir(dup) };
    if d.is_null() {
        let e = std::io::Error::last_os_error();
        unsafe { libc::close(dup) };
        return Err(e);
    }
    let mut names = Vec::new();
    let result = loop {
        unsafe { *errno_ptr() = 0 };
        if cancel.load(Ordering::Relaxed) {
            break Err(std::io::Error::other("cancelled"));
        }
        let ent = unsafe { libc::readdir(d) };
        if ent.is_null() {
            let errno = unsafe { *errno_ptr() };
            break if errno == 0 { Ok(()) } else { Err(std::io::Error::from_raw_os_error(errno)) };
        }
        let name = unsafe { std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()) }.to_bytes();
        if name != b"." && name != b".." {
            names.push(name.to_vec());
        }
    };
    unsafe { libc::closedir(d) };
    result?;
    names.sort();
    Ok(names)
}

enum Work {
    /// A directory still to list: its path under the root.
    Dir(Vec<u8>),
    /// A name met in a listing, with what was found about it.
    Kid(Vec<u8>, std::io::Result<(libc::stat, Vec<u8>)>),
}

/// The entries of the tree under `root` (a file's `content` empty), and a line for each thing
/// that cannot be taken. A directory's name is followed by its own tree (pre-order), the lines
/// in that order.
fn walk(root: &fs::File, shown: &str, problems: &mut Vec<(usize, String)>, seqs: &mut std::collections::HashMap<Vec<u8>, usize>, lister: &Lister, cancel: &Arc<AtomicBool>) -> (Vec<Entry>, bool) {
    let mut out = Vec::new();
    let mut seq = 0usize;
    let mut stack = vec![Work::Dir(Vec::new())];
    while let Some(w) = stack.pop() {
        if cancel.load(Ordering::Relaxed) {
            return (out, true);
        }
        seq += 1;
        match w {
            Work::Dir(rel) => {
                let fd = if rel.is_empty() { root.as_fd().try_clone_to_owned() } else { open_rel(root.as_raw_fd(), &rel, libc::O_RDONLY | libc::O_DIRECTORY) };
                let listed = fd.and_then(|fd| {
                    let names = lister(fd.as_raw_fd())?;
                    #[allow(clippy::type_complexity)]
                    // A `.git` is never entered or sent: a checkout's history, its remotes' URLs.
                    let kids: Vec<(Vec<u8>, std::io::Result<(libc::stat, Vec<u8>)>)> = names
                        .into_iter()
                        .filter(|n| !include::is_dot_git(n))
                        .take_while(|_| !cancel.load(Ordering::Relaxed))
                        .map(|n| {
                            let found = lstat_at(fd.as_raw_fd(), &n).and_then(|st| {
                                let target = if st.st_mode & libc::S_IFMT == libc::S_IFLNK { readlink_at(fd.as_raw_fd(), &n)? } else { Vec::new() };
                                Ok((st, target))
                            });
                            let mut path = rel.clone();
                            if !path.is_empty() {
                                path.push(b'/');
                            }
                            path.extend_from_slice(&n);
                            (path, found)
                        })
                        .collect();
                    Ok(kids)
                });
                match listed {
                    Ok(kids) => {
                        for (path, found) in kids.into_iter().rev() {
                            stack.push(Work::Kid(path, found));
                        }
                    }
                    Err(e) => {
                        problems.push((seq, format!("{}: {e}", display(shown, Path::new(OsStr::from_bytes(&rel))))));
                        if rel.is_empty() {
                            return (out, true);
                        }
                    }
                }
            }
            Work::Kid(path, found) => {
                let at = display(shown, Path::new(OsStr::from_bytes(&path)));
                seqs.insert(path.clone(), seq);
                let (st, target) = match found {
                    Ok(x) => x,
                    Err(e) => {
                        problems.push((seq, format!("{at}: {e}")));
                        continue;
                    }
                };
                let mtime = st.st_mtime.max(0) as u64;
                #[allow(clippy::unnecessary_cast)] // the type differs by platform (macOS: u16)
                let mode = (st.st_mode & 0o777) as u16;
                match st.st_mode & libc::S_IFMT {
                    libc::S_IFLNK => {
                        let depth = path.iter().filter(|b| **b == b'/').count();
                        if leads_out(Path::new(OsStr::from_bytes(&target)), depth) {
                            problems.push((seq, format!("{at}: a symlink that leads out of the recipe directory")));
                        }
                        out.push(Entry { kind: b'l', mode: 0, path, content: target, mtime });
                    }
                    libc::S_IFDIR => {
                        out.push(Entry { kind: b'd', mode, path: path.clone(), content: Vec::new(), mtime });
                        stack.push(Work::Dir(path));
                    }
                    libc::S_IFREG => out.push(Entry { kind: b'f', mode, path, content: Vec::new(), mtime }),
                    _ => problems.push((seq, format!("{at}: not a file, a directory or a symlink"))),
                }
            }
        }
    }
    (out, false)
}

/// `dir` opened one component at a time, each a real directory opened from the one before with
/// `O_NOFOLLOW | O_DIRECTORY`, from `/` for an absolute `dir` and from the physical working
/// directory otherwise; `.` is skipped and `..` taken physically. A component that is a symbolic
/// link, anywhere in `dir` as written, is refused, naming it: a recipe directory is not reached
/// through a link (a checkout's `.hostside/env -> ..` would make its top, untracked and ignored
/// files with it, the recipe directory). Anything else that cannot be opened so is refused
/// with its error; nothing falls back to opening `dir` as given.
fn open_physical(dir: &Path, shown: &str) -> Result<fs::File, String> {
    let bytes = dir.as_os_str().as_bytes();
    let absolute = bytes.starts_with(b"/");
    let start = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(if absolute { "/" } else { "." })
        .map_err(|e| format!("{shown}: {e}"))?;
    let mut cur = OwnedFd::from(start);
    let mut walked = std::path::PathBuf::from(if absolute { "/" } else { "" });
    for part in bytes.split(|b| *b == b'/').filter(|p| !p.is_empty() && *p != b".") {
        walked.push(OsStr::from_bytes(part));
        match open_at(cur.as_raw_fd(), part, SEARCH | libc::O_DIRECTORY) {
            Ok(fd) => cur = fd,
            Err(e) => {
                if let Ok(st) = lstat_at(cur.as_raw_fd(), part) {
                    if st.st_mode & libc::S_IFMT == libc::S_IFLNK {
                        let real = fs::canonicalize(&walked).map(|r| format!(" (its real path is {})", escaped_path(&r))).unwrap_or_default();
                        return Err(format!("{shown}: {} is a symbolic link; a recipe directory is not reached through a symbolic link{real}", escaped_path(&walked)));
                    }
                    if st.st_mode & libc::S_IFMT != libc::S_IFDIR {
                        return Err(format!("{shown}: not a directory"));
                    }
                }
                return Err(format!("{shown}: {e}"));
            }
        }
    }
    // The last directory is listed: opened for reading (a search-only descriptor cannot be).
    let listed = open_at(cur.as_raw_fd(), b".", libc::O_RDONLY | libc::O_DIRECTORY).map_err(|e| format!("{shown}: {e}"))?;
    Ok(fs::File::from(listed))
}

/// The flags a directory on the way is opened with: search alone where the system has it, so a
/// directory you may pass through but not list (mode `0711`) is no obstacle.
#[cfg(target_os = "linux")]
const SEARCH: i32 = libc::O_PATH;
#[cfg(target_os = "macos")]
const SEARCH: i32 = libc::O_SEARCH;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
const SEARCH: i32 = libc::O_RDONLY;

/// A path for a line a person reads: `shown` is escaped text already, and the entry's path
/// under it as `escaped_path` escapes it, so the line says exactly what the name was and
/// nothing in it moves the cursor or is escaped twice.
fn display(shown: &str, rel: &Path) -> String {
    if rel.as_os_str().is_empty() {
        shown.to_string()
    } else if shown.ends_with('/') {
        format!("{shown}{}", escaped_path(rel))
    } else {
        format!("{shown}/{}", escaped_path(rel))
    }
}

/// Whether a symlink's target, followed lexically from a directory `start` levels under the
/// recipe directory, is absolute or climbs above it at any point (the agent's own test,
/// `tarput.rs`'s `climbs`, with the recipe directory for the destination).
fn leads_out(target: &Path, start: usize) -> bool {
    let mut depth = start;
    for c in target.components() {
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

// --- recipe.toml ---

const NOT_A_KEY: &str = "not a key of a recipe";
const NOT_A_NAME: &str = "not an environment's name (1 to 40 of a-z, 0-9 and -, starting with a letter or a digit)";

/// The line for a recipe.toml the parser refused: its line and column, then its message.
fn toml_error(text: &str, e: &toml::de::Error) -> String {
    let at = e.span().map(|s| {
        let before = &text[..s.start.min(text.len())];
        format!("line {}, column {}: ", before.matches('\n').count() + 1, before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1)
    });
    // The message may quote a key as the recipe wrote it, so it is escaped as every word from
    // the file is.
    format!("recipe.toml: {}{}", at.unwrap_or_default(), escape_display(e.message()))
}

/// What `hostside up` reads of a checkout before its build (item 10): the `name` the recipe
/// states (`None` when it states none), and whether `.hostside/capabilities.toml` is there.
#[derive(Debug)]
pub struct CheckoutRecipe {
    pub name: Option<String>,
    pub capabilities_file: bool,
}

/// Why `up` reads no recipe from a checkout: there is none, or the line (without `hostside: `;
/// every path in it escaped, as the read's lines are) saying why not.
#[derive(Debug, PartialEq)]
pub enum NoRecipe {
    Missing,
    Line(String),
}

/// `.hostside/env/recipe.toml` of the checkout whose top is `top`, read through directories this
/// process opened: `top` a component at a time through no link, then `.hostside` and `env`, each
/// opened from the one before and never through a link, and `recipe.toml` from that, never a
/// link and a regular file only (a FIFO would block). `.hostside/capabilities.toml` is looked at
/// from the same `.hostside`, as itself: a link there is refused like the others. Only the file's
/// text and its `name` are looked at; the build reads the whole directory and judges the rest.
pub fn checkout_recipe(top: &Path) -> Result<CheckoutRecipe, NoRecipe> {
    let shown = escaped_path(top);
    let linked = |rel: &str| NoRecipe::Line(format!("{} is a symlink; hostside up reads the recipe directory of the checkout itself, not through a symlink", escaped_path(&top.join(rel))));
    let top_fd = open_physical(top, &shown).map_err(NoRecipe::Line)?;
    // One step down, from a directory opened before: a link refused, a missing one missing.
    let step = |from: RawFd, name: &str, rel: &str, flags: i32| -> Result<OwnedFd, NoRecipe> {
        open_at(from, name.as_bytes(), flags).map_err(|e| match lstat_at(from, name.as_bytes()) {
            Ok(st) if st.st_mode & libc::S_IFMT == libc::S_IFLNK => linked(rel),
            Ok(st) if st.st_mode & libc::S_IFMT != libc::S_IFDIR && flags & libc::O_DIRECTORY != 0 => NoRecipe::Missing,
            Err(e2) if e2.raw_os_error() == Some(libc::ENOENT) => NoRecipe::Missing,
            _ => NoRecipe::Line(format!("{}: {e}", escaped_path(&top.join(rel)))),
        })
    };
    let hostside = step(top_fd.as_raw_fd(), ".hostside", ".hostside", SEARCH | libc::O_DIRECTORY)?;
    let capabilities_file = match lstat_at(hostside.as_raw_fd(), b"capabilities.toml") {
        Ok(st) if st.st_mode & libc::S_IFMT == libc::S_IFLNK => return Err(linked(".hostside/capabilities.toml")),
        Ok(_) => true,
        Err(_) => false,
    };
    let env = step(hostside.as_raw_fd(), "env", ".hostside/env", SEARCH | libc::O_DIRECTORY)?;
    let file = step(env.as_raw_fd(), "recipe.toml", ".hostside/env/recipe.toml", libc::O_RDONLY | libc::O_NONBLOCK)?;
    let path = top.join(".hostside/env/recipe.toml");
    let file = fs::File::from(file);
    if !file.metadata().map_err(|e| NoRecipe::Line(format!("{}: {e}", escaped_path(&path))))?.is_file() {
        return Err(NoRecipe::Missing);
    }
    let name = declared_name(file, &path).map_err(NoRecipe::Line)?;
    Ok(CheckoutRecipe { name, capabilities_file })
}

/// The `name` an opened recipe.toml states, for a command that was not given one: `None` when
/// it states none; the line when it cannot say.
fn declared_name(file: fs::File, path: &Path) -> Result<Option<String>, String> {
    let shown = escaped_path(path);
    let mut bytes = Vec::new();
    file.take(TOML_MAX as u64 + 1).read_to_end(&mut bytes).map_err(|e| format!("{shown}: {e}"))?;
    if bytes.len() > TOML_MAX {
        return Err(format!("{shown}: too big for a recipe.toml (over {})", crate::units::fmt_bytes(TOML_MAX as u64)));
    }
    let text = String::from_utf8(bytes).map_err(|_| "recipe.toml: not UTF-8 text".to_string())?;
    let table: toml::Table = text.parse().map_err(|e| toml_error(&text, &e))?;
    match table.get("name") {
        None => Ok(None),
        Some(toml::Value::String(n)) if is_environment_name(n) => Ok(Some(n.clone())),
        Some(toml::Value::String(_)) => Err(format!("recipe.toml: name: {NOT_A_NAME}")),
        Some(_) => Err("recipe.toml: name: a string, an environment's name, such as \"rust-web\"".to_string()),
    }
}

fn parse(text: &str, name: &str, entries: &[Entry], unread: &[Vec<u8>]) -> Result<Recipe, Vec<String>> {
    let table: toml::Table = match text.parse() {
        Ok(t) => t,
        Err(e) => return Err(vec![toml_error(text, &e)]),
    };
    let mut p = Problems::default();
    let mut r = Recipe {
        name: None,
        include: Vec::new(),
        setup: String::new(),
        profile: Profiles::default(),
        allow: Vec::new(),
        grant_set: None,
        grants: None,
        describe: Default::default(),
        from: None,
        vcpus: None,
        mem: None,
        disk: None,
        timeout: None,
        killed_first: false,
        keep_failed_ms: 86_400_000,
        sandbox: Defaults::default(),
    };
    let (mut setup, mut profile) = (None, None);
    let mut allow_given = false;
    // Check 1 of the broker: both keys in one table. Said once, after the table's keys; neither
    // key's own shape is then judged.
    let both = table.contains_key("profile") && table.contains_key("profiles");
    for (k, v) in &table {
        match k.as_str() {
            "profile" | "profiles" if both => {}
            "setup" => setup = p.string(k, v, "a path inside the directory, such as \"setup.sh\""),
            "profile" => profile = p.string(k, v, "a profile of yours, such as \"deps-rust\""),
            "grant_set" => r.grant_set = p.string(k, v, "a grant set of yours, such as \"read\""),
            "grants" => r.grants = p.names(k, v),
            "describe" => match v.as_table() {
                Some(t) => {
                    for (name, line) in t {
                        if !cap_name(name) {
                            p.add(&format!("describe.{}", escape_display(name)), "is not a capability's name: 1 to 64 of a-z, 0-9, ., _ and -, the first a letter or a digit");
                            continue;
                        }
                        match line.as_str() {
                            Some(l) if describe_ok(l) => {
                                r.describe.insert(name.clone(), l.to_string());
                            }
                            _ => p.add(&format!("describe.{}", escape_display(name)), &format!("one line of 1 to {DESCRIBE_MAX} characters, none a control, invisible or line-separator character")),
                        }
                    }
                }
                None => p.add("describe", "a table, [describe], of names and one line each"),
            },
            "from" => r.from = p.string(k, v, "an environment of yours, such as \"rust-base\""),
            "name" => {
                if let Some(n) = p.string(k, v, "an environment's name, such as \"rust-web\"") {
                    if is_environment_name(&n) {
                        r.name = Some(n);
                    } else {
                        p.add(k, NOT_A_NAME);
                    }
                }
            }
            "include" => match include::patterns(v) {
                Ok(list) => r.include = list,
                Err(why) => p.add(k, &why),
            },
            "vcpus" => r.vcpus = p.vcpus(k, v),
            "mem" => r.mem = p.size(k, v),
            "disk" => r.disk = p.size(k, v),
            "timeout" => r.timeout = p.duration(k, v),
            "killed_first" => match v.as_bool() {
                Some(b) => r.killed_first = b,
                None => p.add(k, "true or false"),
            },
            "keep_failed" => {
                if let Some((_, ms)) = p.duration(k, v) {
                    r.keep_failed_ms = ms;
                }
            }
            "sandbox" => match v.as_table() {
                Some(t) => r.sandbox = sandbox(t, &mut p),
                None => p.add("sandbox", "a table, [sandbox]"),
            },
            "profiles" => r.profile = p.profiles(k, v).unwrap_or_default(),
            ALLOW_KEY => {
                allow_given = true;
                r.allow = p.allow(k, v).unwrap_or_default();
            }
            other => p.add(&escape_display(other), NOT_A_KEY),
        }
    }
    if both {
        p.add("profiles", "give profile or profiles, not both");
    }
    if r.grants.is_some() && r.grant_set.is_some() {
        p.add("grants", "grants and grant_set are one choice: name one of them");
    }
    // A line for a name the recipe asks for, and for no other (`R-94`).
    let asked: Vec<&String> = r.grants.iter().flatten().chain(r.sandbox.grants.iter().flatten()).chain(r.sandbox.wants.iter().flatten()).collect();
    for name in r.describe.keys().filter(|n| !asked.contains(n)) {
        p.add(&format!("describe.{}", escape_display(name)), "names no capability of grants, sandbox.grants or sandbox.wants");
    }
    match setup {
        None if !table.contains_key("setup") => p.add("setup", "required: a path inside the directory, such as \"setup.sh\""),
        None => {}
        Some(s) => match setup_path(&s, entries, unread) {
            Ok(()) => r.setup = s,
            Err(why) => p.add("setup", &why),
        },
    }
    match profile {
        None if !table.contains_key("profile") && !table.contains_key("profiles") && !allow_given => {
            p.add("profile", "required: a profile of yours, such as \"deps-rust\" (or profiles, a list of them, or allow, a list of host names)")
        }
        None => {}
        Some(s) => r.profile = s.into(),
    }
    if let Some(from) = &r.from {
        if !is_environment_name(from) {
            p.add("from", NOT_A_NAME);
        } else if from == name {
            p.add("from", "an environment is not built on itself");
        }
    }
    if p.0.is_empty() {
        Ok(r)
    } else {
        Err(p.0)
    }
}

fn sandbox(t: &toml::Table, p: &mut Problems) -> Defaults {
    let mut d = Defaults::default();
    let both = t.contains_key("profile") && t.contains_key("profiles");
    for (k, v) in t {
        // The key is shown in every line of the table, as the recipe wrote it.
        let key = format!("sandbox.{}", escape_display(k));
        match k.as_str() {
            "profile" | "profiles" if both => {}
            "profile" => d.profile = p.string(&key, v, "a profile of yours, such as \"deps-rust\"").map(Profiles::from),
            "grants" => d.grants = p.names(&key, v),
            "wants" => d.wants = p.names(&key, v),
            "grant_set" => d.grant_set = p.string(&key, v, "a grant set of yours, such as \"read\""),
            "vcpus" => d.vcpus = p.vcpus(&key, v),
            "mem" => d.mem = p.size(&key, v),
            "timeout" => d.timeout = p.duration(&key, v),
            "keep" => match v {
                toml::Value::Boolean(true) => d.keep = Keep::Yes,
                toml::Value::Boolean(false) => d.keep = Keep::No,
                toml::Value::String(s) => match parse_duration_ms(s) {
                    Ok(ms) => d.keep = Keep::For(s.clone(), ms),
                    Err(e) => p.add(&key, &e),
                },
                _ => p.add(&key, "false, true or a duration, such as \"7d\""),
            },
            "profiles" => d.profile = p.profiles(&key, v),
            ALLOW_KEY => d.allow = p.allow(&key, v),
            _ => p.add(&key, NOT_A_KEY),
        }
    }
    if both {
        p.add("sandbox.profiles", "give sandbox.profile or sandbox.profiles, not both");
    }
    if d.grants.is_some() && d.grant_set.is_some() {
        p.add("sandbox.grants", "grants and grant_set are one choice: name one of them");
    }
    if d.wants.is_some() && d.grant_set.is_some() {
        p.add("sandbox.wants", "wants and grant_set are not one list: name grants instead of the set");
    }
    if let Some(both) = d.wants.iter().flatten().find(|w| d.grants.iter().flatten().any(|g| g == *w)) {
        p.add("sandbox.wants", &format!("{both} is in sandbox.grants too; a name is needed or wanted, not both"));
    }
    d
}

/// The longest line of `[describe]`, in characters (proposal 0016, `R-94`).
pub const DESCRIBE_MAX: usize = 120;

/// A `[describe]` line the broker takes (its `valid_describe`): 1 to [`DESCRIBE_MAX`]
/// characters, none a control character, an invisible format character (a bidi control, a
/// zero-width one) or a line or paragraph separator.
fn describe_ok(l: &str) -> bool {
    (1..=DESCRIBE_MAX).contains(&l.chars().count())
        && !l.chars().any(|c| c.is_control() || matches!(c as u32, 0xAD | 0x61C | 0x180E | 0x200B..=0x200F | 0x2028 | 0x2029 | 0x202A..=0x202E | 0x2060..=0x2064 | 0x2066..=0x206F | 0xFEFF | 0xFFF9..=0xFFFB))
}

/// A capability's name by the rule the broker holds every name to (`valid_cap_name`).
fn cap_name(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=64).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b[1..].iter().all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-'))
}

/// `setup`: relative, its parts joined by `/`, none of them empty, `.` or `..`; a regular-file
/// entry of the walk, with its owner's execute bit set.
fn setup_path(s: &str, entries: &[Entry], unread: &[Vec<u8>]) -> Result<(), String> {
    if s.is_empty() || s.starts_with('/') || s.split('/').any(|c| c.is_empty() || c == "." || c == "..") {
        return Err("a path inside the directory, its parts joined by /, none empty, . or ..".into());
    }
    if unread.iter().any(|u| u == s.as_bytes()) {
        return Ok(()); // already a problem of its own
    }
    let shown = escape_display(s);
    match entries.iter().find(|e| e.path == s.as_bytes()) {
        Some(e) if e.kind == b'f' => {
            if e.mode & 0o100 == 0 {
                Err(format!("{shown} is not executable by its owner (chmod u+x)"))
            } else {
                Ok(())
            }
        }
        _ => Err(format!("{shown} is not a regular file of the directory (a symlink, or a path through one, is not)")),
    }
}

#[derive(Default)]
struct Problems(Vec<String>);

impl Problems {
    fn add(&mut self, key: &str, why: &str) {
        self.0.push(format!("recipe.toml: {key}: {why}"));
    }
    fn string(&mut self, key: &str, v: &toml::Value, example: &str) -> Option<String> {
        match v.as_str() {
            Some(s) => Some(s.to_string()),
            None => {
                self.add(key, &format!("a string, {example}"));
                None
            }
        }
    }
    /// Checks 2 of the broker, in its words without the subject, which the key path before them
    /// is: an array of strings, one to eight of them, none twice. Nothing about the names.
    fn profiles(&mut self, key: &str, v: &toml::Value) -> Option<Profiles> {
        let not_names = "must be an array of profile names".to_string();
        let Some(items) = v.as_array() else {
            self.add(key, &not_names);
            return None;
        };
        let Some(names) = items.iter().map(|x| x.as_str().map(String::from)).collect::<Option<Vec<_>>>() else {
            self.add(key, &not_names);
            return None;
        };
        if names.is_empty() || names.len() > PROFILES_MAX {
            self.add(key, "names one to eight profiles");
            return None;
        }
        let mut seen = std::collections::BTreeSet::new();
        if let Some(twice) = names.iter().find(|n| !seen.insert(n.as_str())) {
            self.add(key, &format!("names {} twice", quoted(twice)));
            return None;
        }
        Some(Profiles::list(names))
    }
    /// `allow`: an array of one or more strings, each a host name or a `*.` entry by the one rule
    /// (`hostside_frame::names::name_fault`, which the broker and the runner use), judged
    /// lowercased as the broker judges it; kept as written. Only the first bad entry is said.
    fn allow(&mut self, key: &str, v: &toml::Value) -> Option<Vec<String>> {
        let not_names = "must be an array of one or more host names";
        let Some(items) = v.as_array() else {
            self.add(key, not_names);
            return None;
        };
        let Some(names) = items.iter().map(|x| x.as_str().map(String::from)).collect::<Option<Vec<_>>>() else {
            self.add(key, not_names);
            return None;
        };
        if names.is_empty() {
            self.add(key, not_names);
            return None;
        }
        for n in &names {
            let lower = n.to_ascii_lowercase();
            if let Some(word) = hostside_frame::names::name_fault(&lower) {
                // As the broker shows it: lowercased, cut at 80 characters, then `...`.
                let mut shown = quoted(&lower.chars().take(80).collect::<String>());
                if lower.chars().count() > 80 {
                    shown.push_str("...");
                }
                self.add(key, &format!("{shown} is not a host name or a *. entry ({word})"));
                return None;
            }
        }
        Some(names)
    }
    /// A list of capability names: strings ([] for none).
    fn names(&mut self, key: &str, v: &toml::Value) -> Option<Vec<String>> {
        match v.as_array().map(|a| a.iter().map(|x| x.as_str().map(String::from)).collect::<Option<Vec<_>>>()) {
            Some(Some(g)) => match g.iter().find(|n| !cap_name(n)) {
                // Judged when the recipe is read: nothing is built for a name the broker refuses.
                Some(bad) => {
                    self.add(key, &format!("{} is not a capability's name: 1 to 64 of a-z, 0-9, ., _ and -, the first a letter or a digit", escape_display(bad)));
                    None
                }
                None => Some(g),
            },
            _ => {
                self.add(key, "a list of strings, capability names ([] for none)");
                None
            }
        }
    }
    fn vcpus(&mut self, key: &str, v: &toml::Value) -> Option<u64> {
        match v.as_integer() {
            Some(n) if n >= 1 => Some(n as u64),
            _ => {
                self.add(key, "a whole number, 1 or more");
                None
            }
        }
    }
    fn size(&mut self, key: &str, v: &toml::Value) -> Option<(String, u64)> {
        let Some(s) = v.as_str() else {
            self.add(key, "a size is a string, such as \"1536M\"");
            return None;
        };
        match parse_mib(s) {
            Ok(n) => Some((s.to_string(), n)),
            Err(e) => {
                self.add(key, &e);
                None
            }
        }
    }
    fn duration(&mut self, key: &str, v: &toml::Value) -> Option<(String, u64)> {
        let Some(s) = v.as_str() else {
            self.add(key, "a duration is a string, such as \"20m\"");
            return None;
        };
        match parse_duration_ms(s) {
            Ok(n) => Some((s.to_string(), n)),
            Err(e) => {
                self.add(key, &e);
                None
            }
        }
    }
}

// --- the upload ---

// --- the digest and the upload, made together ---

/// The hash and the archive of the same entries, fed one by one in the digest's order.
struct Sink {
    hash: Sha256,
    tar: tar::Builder<flate2::write::GzEncoder<Vec<u8>>>,
    /// Set from outside: the next piece of a file read fails and the read is dropped.
    cancel: Arc<AtomicBool>,
}

fn tar_header(kind: tar::EntryType, mode: u32, mtime: u64, size: u64) -> tar::Header {
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(kind);
    h.set_mode(mode & 0o777);
    h.set_mtime(mtime);
    h.set_size(size);
    h.set_uid(0);
    h.set_gid(0);
    h
}

/// Passes a file's bytes to the hash (and keeps the first `TOML_MAX` of one wanted whole), and
/// counts them; a read's error is kept, to be told as the file's own.
struct Tee<'a, R> {
    cancel: &'a AtomicBool,
    r: R,
    hash: &'a mut Sha256,
    n: u64,
    keep: Option<&'a mut Vec<u8>>,
    over: bool,
    err: Option<std::io::Error>,
}

impl<R: Read> Read for Tee<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(std::io::Error::other("cancelled"));
        }
        match self.r.read(buf) {
            Ok(n) => {
                self.hash.update(&buf[..n]);
                self.n += n as u64;
                if let Some(k) = self.keep.as_mut() {
                    if k.len() + n > TOML_MAX {
                        self.over = true;
                    } else {
                        k.extend_from_slice(&buf[..n]);
                    }
                }
                Ok(n)
            }
            Err(e) => {
                // A read that std retries (interrupted) is not the file's error.
                if e.kind() != std::io::ErrorKind::Interrupted {
                    self.err = Some(std::io::Error::new(e.kind(), e.to_string()));
                }
                Err(e)
            }
        }
    }
}

impl Sink {
    fn new() -> Result<Sink, String> {
        let mut s = Sink { hash: Sha256::new(), tar: tar::Builder::new(flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default())), cancel: Arc::new(AtomicBool::new(false)) };
        s.tar.follow_symlinks(false);
        let now = crate::units::now_ms().max(0) as u64 / 1000;
        let mut h = tar_header(tar::EntryType::Directory, 0o755, now, 0);
        s.tar.append_data(&mut h, ".recipe/", std::io::empty()).map_err(|e| format!("the archive: {e}"))?;
        Ok(s)
    }

    fn head(&mut self, e: &Entry, content_len: u64) {
        self.hash.update([e.kind]);
        self.hash.update(e.mode.to_be_bytes());
        self.hash.update((e.path.len() as u64).to_be_bytes());
        self.hash.update(&e.path);
        self.hash.update(content_len.to_be_bytes());
    }

    fn at(e: &Entry, dir: bool) -> std::path::PathBuf {
        let mut name = b".recipe/".to_vec();
        name.extend_from_slice(&e.path);
        if dir {
            name.push(b'/');
        }
        Path::new(OsStr::from_bytes(&name)).to_path_buf()
    }

    fn try_other(&mut self, e: &Entry) -> Result<(), String> {
        let fail = |err: std::io::Error| format!("the archive: {err}");
        match e.kind {
            b'd' => {
                self.head(e, 0);
                let mut h = tar_header(tar::EntryType::Directory, e.mode as u32, e.mtime, 0);
                self.tar.append_data(&mut h, Self::at(e, true), std::io::empty()).map_err(fail)
            }
            b'l' => {
                self.head(e, e.content.len() as u64);
                self.hash.update(&e.content);
                let mut h = tar_header(tar::EntryType::Symlink, 0o777, e.mtime, 0);
                self.tar.append_link(&mut h, Self::at(e, false), Path::new(OsStr::from_bytes(&e.content))).map_err(fail)
            }
            _ => Err(format!("the archive: an entry of kind {}", e.kind)),
        }
    }

    /// A file's bytes, from any reader, as many as `len`: the one path a real file and a test's
    /// entry both take. `Err` says why the file was not taken.
    #[allow(clippy::wrong_self_convention)] // the name says from which reader, not the constructor convention clippy expects
    fn from_reader(&mut self, e: &Entry, len: u64, r: &mut dyn Read, keep: Option<&mut Vec<u8>>) -> Result<bool, String> {
        self.head(e, len);
        let mut h = tar_header(tar::EntryType::Regular, e.mode as u32, e.mtime, len);
        let mut tee = Tee { cancel: &self.cancel, r: r.take(len.saturating_add(1)), hash: &mut self.hash, n: 0, keep, over: false, err: None };
        let res = self.tar.append_data(&mut h, Self::at(e, false), &mut tee);
        if let Err(err) = res {
            // The file's own read error first; then the archive's own; a file that gave fewer
            // or more bytes than it had is changed.
            if let Some(read) = tee.err.take() {
                return Err(read.to_string());
            }
            return Err(format!("the archive: {err}"));
        }
        if tee.n != len {
            return Err("changed while it was read; build again".into());
        }
        Ok(tee.over)
    }

    /// A file of the walk, opened under `root` without following a link, and taken whole. `open`
    /// is its path under `root`: the entry's own, or (an included file) its path in the source.
    fn file_at(&mut self, root: &fs::File, open: &[u8], e: &mut Entry, keep: Option<&mut Option<Vec<u8>>>, git_modes: bool) -> Result<(), String> {
        let changed = || "changed while it was read; build again".to_string();
        let fd = match open_rel(root.as_raw_fd(), open, libc::O_RDONLY | libc::O_NONBLOCK) {
            Ok(fd) => fd,
            // Not a link and not a directory any more: it is not what the walk met.
            Err(err) if matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR | libc::ENXIO)) => return Err(changed()),
            Err(err) => return Err(err.to_string()),
        };
        let st = fstat(fd.as_raw_fd()).map_err(|err| err.to_string())?;
        if st.st_mode & libc::S_IFMT != libc::S_IFREG {
            return Err(changed());
        }
        // The mode that is hashed and packed is the opened file's, and the entry says the same.
        // An included file has git's two modes, whatever its source's.
        e.mode = if git_modes { if st.st_mode & 0o100 != 0 { 0o755 } else { 0o644 } } else { (st.st_mode & 0o777) as u16 };
        let size = st.st_size.max(0) as u64;
        // A `recipe.toml` too big to hold is refused before a byte of it is read.
        if keep.is_some() && size > TOML_MAX as u64 {
            return Err(format!("too big for a recipe.toml (over {})", crate::units::fmt_bytes(TOML_MAX as u64)));
        }
        let mut f = fs::File::from(fd);
        let mut buf = Vec::new();
        let over = self.from_reader(e, size, &mut f, keep.as_ref().map(|_| &mut buf))?;
        if let Some(k) = keep {
            if over {
                return Err(format!("too big for a recipe.toml (over {})", crate::units::fmt_bytes(TOML_MAX as u64)));
            }
            *k = Some(buf);
        }
        Ok(())
    }

    fn finish(self, entries: Vec<Entry>) -> Result<Packed, String> {
        let digest: [u8; 32] = self.hash.finalize().into();
        let gz = self.tar.into_inner().map_err(|e| format!("the archive: {e}"))?;
        let tar_gz = gz.finish().map_err(|e| format!("the archive: {e}"))?;
        Ok(Packed { digest, tar_gz, entries, included: Vec::new() })
    }
}

/// The digest of entries already in the order of their paths' bytes (*The digest*), with their
/// bytes in `content`.
pub fn digest_entries(entries: &[Entry]) -> Result<[u8; 32], String> {
    pack_entries(entries).map(|p| p.digest)
}

/// The upload's tar.gz of entries with their bytes in `content`: a directory entry `.recipe`
/// (0755), then every entry as `.recipe/<path>` in the digest's order. A file with its bytes, a
/// directory, a symlink with its target; modes `& 0o777`; the entries' mtimes. The same code as
/// a directory's read makes it with.
pub fn pack(entries: &[Entry]) -> Result<Vec<u8>, String> {
    pack_entries(entries).map(|p| p.tar_gz)
}

pub fn pack_entries(entries: &[Entry]) -> Result<Packed, String> {
    let mut s = Sink::new()?;
    for e in entries {
        match e.kind {
            b'f' => {
                s.from_reader(e, e.content.len() as u64, &mut e.content.as_slice(), None)
                    .map_err(|why| format!("{}: {why}", String::from_utf8_lossy(&e.path)))?;
            }
            _ => s.try_other(e).map_err(|why| format!("{}: {why}", String::from_utf8_lossy(&e.path)))?,
        }
    }
    s.finish(entries.to_vec())
}

// --- the bodies ---

/// The hosts the recipe lists, `{"build": [...], "sandbox": [...]}`, each as written, in the
/// recipe's order, `[]` for a level that lists none (`recipe_hosts` of `--json`).
pub fn hosts(r: &Recipe) -> Value {
    json!({"build": r.allow, "sandbox": r.sandbox.allow.clone().unwrap_or_default()})
}

/// The create of the build's sandbox (step 4): only what the recipe gives, and never a task, env
/// or narrow.
pub fn create_body(r: &Recipe) -> Value {
    let mut b = json!({"persistent": true, "snapshot_expiry_ms": r.keep_failed_ms});
    if !r.profile.is_empty() {
        b[r.profile.key()] = r.profile.value();
    }
    if !r.allow.is_empty() {
        b[ALLOW_KEY] = json!(r.allow);
    }
    match (&r.grant_set, &r.grants) {
        (Some(s), _) => b["grant_set"] = json!(s),
        (None, Some(g)) => b["grants"] = json!(g),
        (None, None) => b["grants"] = json!([]),
    }
    if let Some(v) = r.vcpus {
        b["vcpus"] = json!(v);
    }
    if let Some((_, v)) = &r.mem {
        b["mem_mib"] = json!(v);
    }
    if let Some((_, v)) = &r.disk {
        b["disk_mib"] = json!(v);
    }
    if let Some((_, v)) = &r.timeout {
        b["timeout_ms"] = json!(v);
    }
    if r.killed_first {
        b["killed_first"] = json!(true);
    }
    if let Some(f) = &r.from {
        b["source"] = json!({"environment": f});
    }
    b
}

/// The environment `PUT` (step 6): `sandbox` is always sent, `{}` when `[sandbox]` gives nothing.
pub fn put_body(r: &Recipe, sandbox: &str, digest_hex: &str) -> Value {
    let d = &r.sandbox;
    let mut s = json!({});
    if let Some(v) = &d.profile {
        s[v.key()] = v.value();
    }
    if let Some(v) = &d.allow {
        s[ALLOW_KEY] = json!(v);
    }
    if let Some(v) = &d.grants {
        s["grants"] = json!(v);
    }
    if let Some(v) = &d.grant_set {
        s["grant_set"] = json!(v);
    }
    if let Some(v) = &d.wants {
        s["wants"] = json!(v);
    }
    // The lines of the sandbox's names (`R-106`); a build's alone stay in the recipe.
    let lines: serde_json::Map<String, Value> = r
        .describe
        .iter()
        .filter(|(n, _)| d.grants.iter().flatten().chain(d.wants.iter().flatten()).any(|x| x == *n))
        .map(|(n, l)| (n.clone(), json!(l)))
        .collect();
    if !lines.is_empty() {
        s["describe"] = Value::Object(lines);
    }
    if let Some(v) = d.vcpus {
        s["vcpus"] = json!(v);
    }
    if let Some((_, v)) = &d.mem {
        s["mem_mib"] = json!(v);
    }
    if let Some((_, v)) = &d.timeout {
        s["timeout_ms"] = json!(v);
    }
    match &d.keep {
        Keep::Absent => {}
        Keep::No => s["persistent"] = json!(false),
        Keep::Yes => s["persistent"] = json!(true),
        Keep::For(_, ms) => {
            s["persistent"] = json!(true);
            s["snapshot_expiry_ms"] = json!(ms);
        }
    }
    json!({"source": {"sandbox": sandbox}, "recipe": digest_hex, "sandbox": s})
}

/// What [`save_line`] cannot carry (proposal 0016, `R-106`): `environment save` takes no list of
/// capabilities, so an environment finished by hand has none of the recipe's `[sandbox]` lists.
/// The words that say so, for a recipe with any.
pub fn save_note(r: &Recipe) -> Option<&'static str> {
    let d = &r.sandbox;
    (d.grants.is_some() || d.grant_set.is_some() || d.wants.is_some())
        .then_some("it leaves out the recipe's sandbox.grants, grant_set, wants and describe: environment save carries no capabilities; build again to keep them")
}

/// `hostside environment save NAME BOX` with `[sandbox]` as its options, but its lists: the
/// line that finishes a build by hand.
pub fn save_line(name: &str, sandbox: &str, d: &Defaults) -> String {
    let mut parts: Vec<String> = vec!["hostside".into(), "environment".into(), "save".into(), quote(name), quote(sandbox)];
    let mut opt = |flag: &str, value: Option<&str>| {
        parts.push(flag.into());
        if let Some(v) = value {
            parts.push(quote(v));
        }
    };
    if let Some(p) = &d.profile {
        p.names().iter().for_each(|n| opt("--profile", Some(n)));
    }
    if let Some(a) = &d.allow {
        a.iter().for_each(|n| opt("--allow", Some(n)));
    }
    if let Some(v) = d.vcpus {
        opt("--vcpus", Some(&v.to_string()));
    }
    if let Some((s, _)) = &d.mem {
        opt("--mem", Some(s));
    }
    if let Some((s, _)) = &d.timeout {
        opt("--timeout", Some(s));
    }
    match &d.keep {
        Keep::Absent => {}
        Keep::No => opt("--no-keep", None),
        Keep::Yes => opt("--keep", None),
        Keep::For(s, _) => {
            opt("--keep", Some(s));
        }
    }
    parts.join(" ")
}

/// A word for a shell: as it is when it holds nothing a shell reads, else in single quotes.
fn quote(s: &str) -> String {
    if !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-:@%+=,/".contains(&b)) {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recipe_display_escapes_terminal_sequences() {
        // The walk reports what it cannot take with the path as it lies on disk, and a name
        // holds what the maker of the directory put there: here a FIFO named with an ESC, a
        // C1 control, and bidi and zero-width marks. Every line `read` returns is printed as
        // it comes (the build's progress, its refusals), so it must be one physical line with
        // nothing a terminal acts on: the escaping at `read_listing_from` turns the hostile
        // bytes into their written forms. Without it, the raw bytes reach the line and this
        // fails.
        let dir = scratch();
        std::fs::write(dir.join("recipe.toml"), RECIPE).unwrap();
        std::fs::write(dir.join("setup.sh"), SETUP).unwrap();
        let hostile = "pipe\x1b]0;p\u{9b}\u{202e}\u{200b}".to_string();
        fifo(&dir.join(&hostile), 0o644);
        let Err(lines) = read(&dir, "esc") else { panic!("a recipe with a FIFO in it is refused") };
        assert!(lines.iter().any(|l| l.contains("\\x1B]0;p") && l.contains("\\u{9b}") && l.contains("\\u{202e}") && l.contains("\\u{200b}")), "the hostile name is reported, escaped: {lines:?}");
        assert!(lines.iter().all(|l| !l.contains('\x1b') && !l.contains('\u{9b}') && !l.contains('\u{202e}') && !l.contains('\u{200b}')), "no raw control, C1 or bidi byte reaches a line: {lines:?}");
    }

    use std::os::unix::fs::{symlink, PermissionsExt};

    fn f(path: &str, mode: u16, content: &str) -> Entry {
        Entry { kind: b'f', mode, path: path.into(), content: content.into(), mtime: 0 }
    }
    fn d(path: &str, mode: u16) -> Entry {
        Entry { kind: b'd', mode, path: path.into(), content: vec![], mtime: 0 }
    }
    fn l(path: &str, target: &str) -> Entry {
        Entry { kind: b'l', mode: 0, path: path.into(), content: target.into(), mtime: 0 }
    }
    fn hx(es: &[Entry]) -> String {
        hex(&digest_entries(es).unwrap())
    }

    const RECIPE: &str = "setup = \"setup.sh\"\nprofile = \"deps-apt\"\n";
    const SETUP: &str = "#!/bin/sh\nset -e\napt-get install -y sqlite3\n";

    /// The directories of V1 to V7, as entry lists.
    fn vectors() -> Vec<(&'static str, Vec<Entry>, &'static str)> {
        let v1 = |toml_mode: u16, setup_mode: u16, link: &str| {
            vec![d("lib", 0o755), l("lib/run", link), f("recipe.toml", toml_mode, RECIPE), f("setup.sh", setup_mode, SETUP)]
        };
        vec![
            ("V0", vec![], "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            ("V1", v1(0o644, 0o755, "../setup.sh"), "369b72807037306b763f101e6e0ce70bc46cb04491998ee95ab0fabf559a2899"),
            ("V2", v1(0o640, 0o755, "../setup.sh"), "32873de2fd4fbc4e7b1e00bef01fa6fd9e31006916db79b9239afd7047169cf1"),
            ("V3", v1(0o644, 0o644, "../setup.sh"), "78177090d5d538e92519da42dafed25545314e0b0b343213a4034c39e6ae2a97"),
            ("V4", v1(0o644, 0o755, "../recipe.toml"), "41ed729fafbd77ea638f1d1919c9125b299a6ca99acea5bb7ee1d5c87d977462"),
            ("V5", vec![f("ab", 0o644, "c")], "b89861fc0c7ff205ee110f7db90dffda64ff8e5ed220e47cfe6519035774e6de"),
            ("V6", vec![f("a", 0o644, "bc")], "b627a7c6c43bfafe360d6c6ff5fb7ebbe8401840a6fe4009c3e9734fc39a788f"),
            ("V7", vec![d("a", 0o755), f("a-b", 0o644, "2\n"), f("a/b", 0o644, "1\n")], "286bd8e30dedfc5dc05a21d273365e72e7cfd5872bfe1b2298973450ee2eabb2"),
        ]
    }

    #[test]
    fn digest_vectors_from_entries() {
        for (name, entries, want) in vectors() {
            assert_eq!(hx(&entries), want, "{name}");
        }
        // The two entries the page writes out in bytes.
        let mut h = Sha256::new();
        h.update(hex_bytes("64 01 ed 00 00 00 00 00 00 00 03 6c 69 62 00 00 00 00 00 00 00 00"));
        let by_hand: [u8; 32] = h.finalize().into();
        assert_eq!(digest_entries(&[d("lib", 0o755)]).unwrap(), by_hand);
        let mut h = Sha256::new();
        h.update(hex_bytes("6c 00 00 00 00 00 00 00 00 00 07 6c 69 62 2f 72 75 6e 00 00 00 00 00 00 00 0b 2e 2e 2f 73 65 74 75 70 2e 73 68"));
        let by_hand: [u8; 32] = h.finalize().into();
        assert_eq!(digest_entries(&[l("lib/run", "../setup.sh")]).unwrap(), by_hand);
    }

    fn hex_bytes(s: &str) -> Vec<u8> {
        s.split_whitespace().map(|b| u8::from_str_radix(b, 16).unwrap()).collect()
    }

    #[test]
    fn digest_changes_with_mode_target_and_a_moved_byte() {
        let v: std::collections::HashMap<_, _> = vectors().into_iter().map(|(n, e, _)| (n, hx(&e))).collect();
        // A read bit, the execute bits, a target: each a digest of its own.
        assert_ne!(v["V1"], v["V2"]);
        assert_ne!(v["V1"], v["V3"]);
        assert_ne!(v["V1"], v["V4"]);
        assert_ne!(v["V2"], v["V3"]);
        // A byte moved between a path and its content.
        assert_ne!(v["V5"], v["V6"]);
        // The type is in it: a file and a directory of one name and mode differ.
        assert_ne!(hx(&[f("x", 0o755, "")]), hx(&[d("x", 0o755)]));
        // A symlink to a path and a file holding that path as its bytes differ.
        assert_ne!(hx(&[l("x", "y")]), hx(&[f("x", 0, "y")]));
    }

    #[test]
    fn digest_order_is_by_path_bytes() {
        // `a`, `a-b`, `a/b`: `-` is 0x2D and `/` is 0x2F.
        let v7 = &vectors()[7].1;
        assert_eq!(v7.iter().map(|e| String::from_utf8_lossy(&e.path).into_owned()).collect::<Vec<_>>(), ["a", "a-b", "a/b"]);
        // The order of a walk that finishes a directory first gives another hash.
        let depth_first = vec![d("a", 0o755), f("a/b", 0o644, "1\n"), f("a-b", 0o644, "2\n")];
        assert_ne!(hx(&depth_first), hx(v7));
        // Bytes, unsigned: 0xFF after 0x7F.
        let mut high = f("a", 0o644, "");
        high.path = vec![0xff];
        let low = f("z", 0o644, "");
        let mut sorted = [high.clone(), low.clone()];
        sorted.sort_by(|a, b| a.path.cmp(&b.path));
        assert_eq!(sorted[0].path, b"z");
    }


    /// Whether the file system takes a name that is not UTF-8: a Mac's (APFS) refuses to make one.
    const ANY_BYTES_IN_NAMES: bool = !cfg!(target_os = "macos");

    fn fifo(path: &Path, mode: libc::mode_t) {
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c` is a string ended by a NUL that lives through the call.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), mode) }, 0);
    }

    /// A fresh scratch directory under TMPDIR, with umask 0 for the modes the test sets. By its
    /// real path: a recipe directory is not reached through a link, and a Mac's TMPDIR has one.
    pub(super) fn scratch() -> std::path::PathBuf {
        let dir = Scratch(tempfile::Builder::new().prefix("recipe-").tempdir_in(fs::canonicalize(std::env::temp_dir()).unwrap()).unwrap());
        let path = dir.0.path().to_path_buf();
        KEPT.with(|k| k.borrow_mut().push(dir));
        path
    }

    thread_local! {
        /// The scratch directories of the test whose thread this is (each test has one of its own):
        /// removed when it ends, a failing test's too.
        static KEPT: std::cell::RefCell<Vec<Scratch>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    /// A scratch directory that is removed when it is dropped: the directories a test left
    /// without their write bit get it back first.
    struct Scratch(tempfile::TempDir);

    impl Drop for Scratch {
        fn drop(&mut self) {
            fn restore(dir: &Path) {
                if !fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir()) {
                    return;
                }
                let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
                for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
                    restore(&entry.path());
                }
            }
            restore(self.0.path());
        }
    }

    fn put(dir: &Path, rel: &str, mode: u32, content: &str) {
        let p = dir.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, content).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn mkdir(dir: &Path, rel: &str, mode: u32) {
        fs::create_dir_all(dir.join(rel)).unwrap();
        fs::set_permissions(dir.join(rel), fs::Permissions::from_mode(mode)).unwrap();
    }

    /// V1 on disk.
    fn v1(dir: &Path, toml_mode: u32, setup_mode: u32, link: &str) {
        put(dir, "recipe.toml", toml_mode, RECIPE);
        put(dir, "setup.sh", setup_mode, SETUP);
        mkdir(dir, "lib", 0o755);
        symlink(link, dir.join("lib/run")).unwrap();
    }

    /// The digest of a directory as the walk and the read make it (the checks of `recipe.toml`
    /// come after it).
    fn dir_digest(dir: &Path) -> String {
        let flag = Arc::new(AtomicBool::new(false));
        let seen = flag.clone();
        let t = tree(dir, None, &|_| {}, &move |fd| list(fd, &seen), &flag).unwrap();
        assert!(t.problems.is_empty(), "{:?}", t.problems);
        hex(&t.sink.finish(t.nodes).unwrap().digest)
    }

    #[test]
    fn digest_vectors_from_a_directory() {
        let want: std::collections::HashMap<_, _> = vectors().into_iter().map(|(n, _, h)| (n, h)).collect();
        for (name, setup_mode, toml_mode, link) in [
            ("V1", 0o755, 0o644, "../setup.sh"),
            ("V2", 0o755, 0o640, "../setup.sh"),
            ("V3", 0o644, 0o644, "../setup.sh"),
            ("V4", 0o755, 0o644, "../recipe.toml"),
        ] {
            let dir = scratch();
            v1(&dir, toml_mode, setup_mode, link);
            // V3 has no executable setup: the digest is of the walk, which the checks come after.
            assert_eq!(dir_digest(&dir), want[name], "{name}");
        }
        // V0, V5, V6 and V7.
        assert_eq!(dir_digest(&scratch()), want["V0"]);
        for (name, files) in [("V5", vec![("ab", "c")]), ("V6", vec![("a", "bc")])] {
            let dir = scratch();
            for (p, c) in files {
                put(&dir, p, 0o644, c);
            }
            assert_eq!(dir_digest(&dir), want[name], "{name}");
        }
        let dir = scratch();
        mkdir(&dir, "a", 0o755);
        put(&dir, "a/b", 0o644, "1\n");
        put(&dir, "a-b", 0o644, "2\n");
        assert_eq!(dir_digest(&dir), want["V7"]);
    }

    #[test]
    fn tree_refuses_a_fifo_and_links_that_leave() {
        let base = scratch();
        let dir = base.join("rust-web");
        fs::create_dir(&dir).unwrap();
        v1(&dir, 0o644, 0o755, "../setup.sh");
        let shown = dir.display().to_string();
        let one = |setup: &dyn Fn(&Path)| -> Vec<String> {
            let d = scratch();
            let d = d.join("rust-web");
            fs::create_dir(&d).unwrap();
            v1(&d, 0o644, 0o755, "../setup.sh");
            setup(&d);
            match read(&d, "rust-web") {
                Ok(_) => vec![],
                Err(p) => p.into_iter().map(|l| l.replace(&d.display().to_string(), "rust-web")).collect(),
            }
        };
        assert!(read(&dir, "rust-web").is_ok(), "V1 is taken: {shown}");
        let out = "a symlink that leads out of the recipe directory";
        assert_eq!(one(&|d| symlink("/etc/passwd", d.join("abs")).unwrap()), [format!("rust-web/abs: {out}")]);
        assert_eq!(one(&|d| symlink("../../x", d.join("up")).unwrap()), [format!("rust-web/up: {out}")]);
        assert_eq!(one(&|d| { mkdir(d, "a", 0o755); symlink("../../x", d.join("a/up")).unwrap() }), [format!("rust-web/a/up: {out}")]);
        // Lexically out, though on the host it lands inside.
        assert_eq!(one(&|d| { mkdir(d, "a", 0o755); symlink("../../rust-web/setup.sh", d.join("a/b")).unwrap() }), [format!("rust-web/a/b: {out}")]);
        // Climbing and coming back in is out too, once it is above the directory.
        assert_eq!(one(&|d| symlink("../rust-web/setup.sh", d.join("x")).unwrap()), [format!("rust-web/x: {out}")]);
        // Taken: a link that stays inside, however it gets there; and a dangling one.
        assert!(one(&|d| symlink("lib/../setup.sh", d.join("ok")).unwrap()).is_empty());
        assert!(one(&|d| symlink("nowhere", d.join("dangling")).unwrap()).is_empty());
        // A fifo.
        let fifo = |d: &Path| {
            fifo(&d.join("pipe"), 0o644);
        };
        assert_eq!(one(&fifo), ["rust-web/pipe: not a file, a directory or a symlink"]);
        // A dangling link inside is hashed, as a link.
        let d = scratch();
        v1(&d, 0o644, 0o755, "../setup.sh");
        symlink("nowhere", d.join("dangling")).unwrap();
        let (_, es) = read(&d, "x").unwrap();
        let e = es.entries.iter().find(|e| e.path == b"dangling").unwrap();
        assert_eq!((e.kind, e.content.as_slice()), (b'l', b"nowhere".as_slice()));
    }

    #[test]
    fn tree_regular_files_and_one_read() {
        let msg = |r: Result<(Recipe, Packed), Vec<String>>| r.map(|_| ()).unwrap_err().join("\n");
        // `recipe.toml` a symlink.
        let d = scratch();
        put(&d, "real.toml", 0o644, RECIPE);
        put(&d, "setup.sh", 0o755, SETUP);
        symlink("real.toml", d.join("recipe.toml")).unwrap();
        assert!(msg(read(&d, "x")).contains("recipe.toml: not a regular file of the directory"));
        // `setup` a symlink.
        let d = scratch();
        put(&d, "recipe.toml", 0o644, RECIPE);
        put(&d, "real.sh", 0o755, SETUP);
        symlink("real.sh", d.join("setup.sh")).unwrap();
        assert!(msg(read(&d, "x")).contains("recipe.toml: setup: setup.sh is not a regular file of the directory"), "{}", msg(read(&d, "x")));
        // `setup` under a symlinked directory.
        let d = scratch();
        put(&d, "recipe.toml", 0o644, "setup = \"bin/setup.sh\"\nprofile = \"p\"\n");
        put(&d, "real/setup.sh", 0o755, SETUP);
        symlink("real", d.join("bin")).unwrap();
        assert!(msg(read(&d, "x")).contains("setup: bin/setup.sh is not a regular file"), "{}", msg(read(&d, "x")));
        // A hard link is two files; a setuid file is hashed as its nine bits.
        let d = scratch();
        v1(&d, 0o644, 0o755, "../setup.sh");
        fs::hard_link(d.join("setup.sh"), d.join("again.sh")).unwrap();
        put(&d, "suid", 0o4755, "x");
        let (_, es) = read(&d, "x").unwrap();
        let find = |p: &str| es.entries.iter().find(|e| e.path == p.as_bytes()).unwrap().clone();
        assert_eq!(find("again.sh").mode, find("setup.sh").mode);
        assert_eq!(find("suid").mode, 0o755);
        let d2 = scratch();
        v1(&d2, 0o644, 0o755, "../setup.sh");
        put(&d2, "again.sh", 0o755, SETUP);
        put(&d2, "suid", 0o755, "x");
        assert_eq!(es.digest, read(&d2, "x").unwrap().1.digest, "a hard link is a file of its own, and the setuid bit is not in the digest");
        // Not a directory; a symlink to one is refused (a recipe directory is not reached through one).
        let d = scratch();
        put(&d, "file", 0o644, "x");
        assert_eq!(read(&d.join("file"), "x").map(|_| ()).unwrap_err(), [format!("{}/file: not a directory", d.display())]);
        let r = scratch();
        let real = r.join("real");
        fs::create_dir(&real).unwrap();
        v1(&real, 0o644, 0o755, "../setup.sh");
        symlink("real", r.join("link")).unwrap();
        assert!(read(&r.join("link"), "x").unwrap_err()[0].contains("link is a symbolic link"));
        assert!(read(&real, "x").is_ok());
    }

    #[test]
    fn pack_matches_the_entries() {
        let d = scratch();
        v1(&d, 0o644, 0o755, "../setup.sh");
        put(&d, "files/nginx.conf", 0o600, "worker 1;\n");
        let (_, packed) = read(&d, "x").unwrap();
        let gz = packed.tar_gz.clone();
        let es = packed.entries.clone();
        let mut ar = tar::Archive::new(flate2::read::GzDecoder::new(gz.as_slice()));
        let mut seen = Vec::new();
        for e in ar.entries().unwrap() {
            let mut e = e.unwrap();
            let path = e.path().unwrap().to_string_lossy().trim_end_matches('/').to_string();
            let kind = e.header().entry_type();
            let mode = e.header().mode().unwrap();
            let target = e.link_name().unwrap().map(|t| t.to_string_lossy().into_owned());
            let mut body = Vec::new();
            e.read_to_end(&mut body).unwrap();
            seen.push((path, kind, mode, target, body));
        }
        assert_eq!((seen[0].0.as_str(), seen[0].1, seen[0].2), (".recipe", tar::EntryType::Directory, 0o755));
        assert_eq!(seen.len(), es.len() + 1);
        for (got, want) in seen[1..].iter().zip(&es) {
            assert_eq!(got.0, format!(".recipe/{}", String::from_utf8_lossy(&want.path)));
            match want.kind {
                b'f' => assert_eq!((got.1, got.2, &got.4), (tar::EntryType::Regular, want.mode as u32, &fs::read(d.join(String::from_utf8_lossy(&want.path).as_ref())).unwrap())),
                b'd' => assert_eq!((got.1, got.2), (tar::EntryType::Directory, want.mode as u32)),
                _ => assert_eq!((got.1, got.3.as_deref()), (tar::EntryType::Symlink, Some(String::from_utf8_lossy(&want.content).as_ref()))),
            }
        }
        // Unpacked and walked again: the same digest.
        let out = scratch();
        let mut ar = tar::Archive::new(flate2::read::GzDecoder::new(gz.as_slice()));
        ar.set_preserve_permissions(true);
        ar.unpack(&out).unwrap();
        let (_, again) = read(&out.join(".recipe"), "x").unwrap();
        // The root's own mode is fixed (0755) and not in the digest.
        assert_eq!(again.digest, packed.digest);
    }

    fn table(toml: &str) -> Vec<String> {
        let entries = [f("setup.sh", 0o755, "#!/bin/sh\n"), f("plain", 0o644, ""), l("link", "setup.sh"), d("dir", 0o755)];
        match parse(toml, "rust-web", &entries, &[]) {
            Ok(_) => vec![],
            Err(p) => p,
        }
    }

    #[test]
    fn recipe_refusals() {
        let ok = "setup = \"setup.sh\"\nprofile = \"p\"\n";
        let with = |extra: &str| format!("{ok}{extra}\n");
        for (toml, want) in [
            (with("mem = 1536"), "recipe.toml: mem: a size is a string, such as \"1536M\""),
            (with("disk = 8"), "recipe.toml: disk: a size is a string, such as \"1536M\""),
            (with("timeout = 20"), "recipe.toml: timeout: a duration is a string, such as \"20m\""),
            (with("keep_failed = true"), "recipe.toml: keep_failed: a duration is a string, such as \"20m\""),
            (with("vcpus = 0"), "recipe.toml: vcpus: a whole number, 1 or more"),
            (with("vcpus = \"2\""), "recipe.toml: vcpus: a whole number, 1 or more"),
            (with("vcpus = -1"), "recipe.toml: vcpus: a whole number, 1 or more"),
            (with("mem = \"0\""), "recipe.toml: mem: \"0\": a whole number of MiB, more than zero (examples: 512, 512M, 2G)"),
            (with("mem = \"1.5M\""), "recipe.toml: mem: \"1.5M\": a whole number of MiB, more than zero (examples: 512, 512M, 2G)"),
            (with("mem = \"lots\""), "recipe.toml: mem: \"lots\" is not a size (examples: 512M, 2G, 1.5GiB, 4096)"),
            (with("timeout = \"0s\""), "recipe.toml: timeout: \"0s\": a duration must be more than zero"),
            (with("timeout = \"soon\""), "recipe.toml: timeout: \"soon\" is not a duration (examples: 90, 30s, 5m, 1h30m, 500ms)"),
            (with("frob = 1"), "recipe.toml: frob: not a key of a recipe"),
            (with("[frob]\nx = 1"), "recipe.toml: frob: not a key of a recipe"),
            (with("[sandbox]\ndisk = \"8G\""), "recipe.toml: sandbox.disk: not a key of a recipe"),
            (with("[sandbox]\nenv = {}"), "recipe.toml: sandbox.env: not a key of a recipe"),
            (with("from = \"Rust\""), "recipe.toml: from: not an environment's name (1 to 40 of a-z, 0-9 and -, starting with a letter or a digit)"),
            (with("from = \"rust-web\""), "recipe.toml: from: an environment is not built on itself"),
            (with("from = 3"), "recipe.toml: from: a string, an environment of yours, such as \"rust-base\""),
            (with("[sandbox]\ngrants = []\ngrant_set = \"read\""), "recipe.toml: sandbox.grants: grants and grant_set are one choice: name one of them"),
            (with("[sandbox]\ngrants = [1]"), "recipe.toml: sandbox.grants: a list of strings, capability names ([] for none)"),
            (with("[sandbox]\nkeep = 7"), "recipe.toml: sandbox.keep: false, true or a duration, such as \"7d\""),
            (with("[sandbox]\nkeep = \"0\""), "recipe.toml: sandbox.keep: \"0\": a duration must be more than zero"),
            ("profile = \"p\"\n".into(), "recipe.toml: setup: required: a path inside the directory, such as \"setup.sh\""),
            ("setup = \"setup.sh\"\n".into(), "recipe.toml: profile: required: a profile of yours, such as \"deps-rust\" (or profiles, a list of them, or allow, a list of host names)"),
            ("setup = 1\nprofile = \"p\"\n".into(), "recipe.toml: setup: a string, a path inside the directory, such as \"setup.sh\""),
        ] {
            assert_eq!(table(&toml), [want], "{toml}");
        }
        // setup: its rule, its entry, its owner's execute bit.
        let rule = "a path inside the directory, its parts joined by /, none empty, . or ..";
        for bad in ["", "/setup.sh", "./setup.sh", "a//b", "a/../setup.sh", "setup.sh/", "../x"] {
            assert_eq!(table(&format!("setup = {bad:?}\nprofile = \"p\"\n")), [format!("recipe.toml: setup: {rule}")], "{bad}");
        }
        for (s, why) in [
            ("plain", "plain is not executable by its owner (chmod u+x)"),
            ("link", "link is not a regular file of the directory (a symlink, or a path through one, is not)"),
            ("dir", "dir is not a regular file of the directory (a symlink, or a path through one, is not)"),
            ("nope", "nope is not a regular file of the directory (a symlink, or a path through one, is not)"),
        ] {
            assert_eq!(table(&format!("setup = {s:?}\nprofile = \"p\"\n")), [format!("recipe.toml: setup: {why}")], "{s}");
        }
        // Several problems in one file: every line, in the keys' alphabetical order (a TOML table is read sorted).
        let all = table("setup = \"setup.sh\"\nprofile = 1\nvcpus = 0\nmem = 5\nfrob = 1\n[sandbox]\ndisk = \"1G\"\n");
        assert_eq!(all.len(), 5, "{all:?}");
        // Not TOML: the parser's line and message.
        let bad = table("setup = \n");
        assert_eq!(bad.len(), 1);
        assert!(bad[0].starts_with("recipe.toml: line 1, column "), "{bad:?}");
    }

    #[test]
    fn recipe_reads_the_docs_example() {
        let toml = "from = \"rust-base\"\nsetup = \"setup.sh\"\nprofile = \"deps-rust\"\nvcpus = 2\nmem = \"1536M\"\ndisk = \"8G\"\ntimeout = \"20m\"\nkeep_failed = \"24h\"\n\n[sandbox]\nprofile = \"deps-rust\"\ngrants = []\nmem = \"1536M\"\nkeep = \"7d\"\n";
        let r = parse(toml, "rust-web", &[f("setup.sh", 0o755, "")], &[]).unwrap();
        assert_eq!(r.from.as_deref(), Some("rust-base"));
        assert_eq!((r.vcpus, r.mem.clone(), r.disk.clone(), r.timeout.clone()), (Some(2), Some(("1536M".into(), 1536)), Some(("8G".into(), 8192)), Some(("20m".into(), 1_200_000))));
        assert_eq!(r.keep_failed_ms, 86_400_000);
        assert_eq!(r.sandbox.keep, Keep::For("7d".into(), 604_800_000));
        assert_eq!(r.sandbox.grants, Some(vec![]));
    }

    fn recipe(toml: &str) -> Recipe {
        parse(toml, "rust-web", &[f("setup.sh", 0o755, "")], &[]).unwrap_or_else(|p| panic!("{p:?}"))
    }

    #[test]
    fn wants_the_build_s_grants_and_describe() {
        let digest = "ab";
        let ok = "setup = \"setup.sh\"\nprofile = \"p\"\n";
        let r = recipe(&format!(
            "{ok}grants = [\"repo.fetch\"]\n[sandbox]\ngrants = [\"repo.push\"]\nwants = [\"tracker.write\"]\n[describe]\n\"repo.fetch\" = \"reads the code\"\n\"tracker.write\" = \"files issues\"\n"
        ));
        // The build's create names the top-level grants; the environment keeps the sandbox's
        // lists and the lines of the sandbox's names alone.
        assert_eq!(create_body(&r)["grants"], json!(["repo.fetch"]));
        assert_eq!(
            put_body(&r, "b", digest)["sandbox"],
            json!({"grants": ["repo.push"], "wants": ["tracker.write"], "describe": {"tracker.write": "files issues"}})
        );
        assert!(save_note(&r).is_some(), "environment save takes no list");
        assert!(save_note(&recipe(&format!("{ok}[sandbox]\ngrants = []\n"))).is_some(), "an empty list is a list");
        assert_eq!(save_note(&recipe(&format!("{ok}[sandbox]\nmem = \"1G\"\n"))), None);
        // grant_set alone still names the set.
        assert_eq!(create_body(&recipe(&format!("{ok}grant_set = \"read\"\n")))["grant_set"], "read");
        let long = "x".repeat(DESCRIBE_MAX + 1);
        for (extra, want) in [
            ("grants = [\"a\"]\ngrant_set = \"s\"", "recipe.toml: grants: grants and grant_set are one choice: name one of them"),
            ("grants = \"a\"", "recipe.toml: grants: a list of strings, capability names ([] for none)"),
            ("[sandbox]\nwants = [1]", "recipe.toml: sandbox.wants: a list of strings, capability names ([] for none)"),
            ("[sandbox]\nwants = [\"a\"]\ngrant_set = \"s\"", "recipe.toml: sandbox.wants: wants and grant_set are not one list: name grants instead of the set"),
            ("[sandbox]\nwants = [\"a\"]\ngrants = [\"a\"]", "recipe.toml: sandbox.wants: a is in sandbox.grants too; a name is needed or wanted, not both"),
            ("describe = 1", "recipe.toml: describe: a table, [describe], of names and one line each"),
            ("[describe]\na = \"x\"", "recipe.toml: describe.a: names no capability of grants, sandbox.grants or sandbox.wants"),
                    // Every name by the capability rule, when the recipe is read (finding S3-9).
            ("grants = [\"Bad Name\"]", "recipe.toml: grants: Bad Name is not a capability's name: 1 to 64 of a-z, 0-9, ., _ and -, the first a letter or a digit"),
            ("[sandbox]\ngrants = [\"ok\", \"UPPER\"]", "recipe.toml: sandbox.grants: UPPER is not a capability's name: 1 to 64 of a-z, 0-9, ., _ and -, the first a letter or a digit"),
            ("[sandbox]\nwants = [\".dot\"]", "recipe.toml: sandbox.wants: .dot is not a capability's name: 1 to 64 of a-z, 0-9, ., _ and -, the first a letter or a digit"),
            ("grants = [\"a\"]\n[describe]\n\"A b\" = \"x\"", "recipe.toml: describe.A b: is not a capability's name: 1 to 64 of a-z, 0-9, ., _ and -, the first a letter or a digit"),
        ] {
            assert_eq!(table(&format!("{ok}{extra}\n")), [want], "{extra}");
        }
        // Not printable (finding S3-7): a bidi override, a zero-width space, a line separator.
        for line in ["\"\"", "\"a\\nb\"", &format!("\"{long}\""), "\"safe \\u202Etxt\"", "\"a\\u200Bb\"", "\"a\\u2028b\""] {
            assert_eq!(
                table(&format!("{ok}grants = [\"a\"]\n[describe]\na = {line}\n")),
                [format!("recipe.toml: describe.a: one line of 1 to {DESCRIBE_MAX} characters, none a control, invisible or line-separator character")],
                "{line}"
            );
        }
        let at_most = "y".repeat(DESCRIBE_MAX);
        recipe(&format!("{ok}grants = [\"a\"]\n[describe]\na = \"{at_most}\"\n"));
    }

    #[test]
    fn recipe_maps_to_bodies() {
        let docs = recipe("setup = \"setup.sh\"\nprofile = \"deps-rust\"\nmem = \"1536M\"\ndisk = \"8G\"\nvcpus = 2\ntimeout = \"20m\"\n[sandbox]\nprofile = \"deps-rust\"\ngrants = []\nmem = \"1536M\"\nkeep = \"7d\"\n");
        assert_eq!(
            create_body(&docs),
            json!({"persistent": true, "snapshot_expiry_ms": 86_400_000, "profile": "deps-rust", "grants": [],
                   "vcpus": 2, "mem_mib": 1536, "disk_mib": 8192, "timeout_ms": 1_200_000})
        );
        let digest = "369b72807037306b763f101e6e0ce70bc46cb04491998ee95ab0fabf559a2899";
        assert_eq!(
            put_body(&docs, "sw-dev-14", digest),
            json!({"source": {"sandbox": "sw-dev-14"}, "recipe": digest,
                   "sandbox": {"profile": "deps-rust", "grants": [], "mem_mib": 1536, "persistent": true, "snapshot_expiry_ms": 604_800_000}})
        );
        // A minimal recipe: nothing but what it states, `"grants": []`, and `"sandbox": {}`.
        let min = recipe("setup = \"setup.sh\"\nprofile = \"p\"\n");
        assert_eq!(create_body(&min), json!({"persistent": true, "snapshot_expiry_ms": 86_400_000, "profile": "p", "grants": []}));
        assert_eq!(put_body(&min, "b", digest), json!({"source": {"sandbox": "b"}, "recipe": digest, "sandbox": {}}));
        // `from`, and a grant set in place of `"grants": []`, never both; keep_failed in ms.
        let from = recipe("setup = \"setup.sh\"\nprofile = \"p\"\nfrom = \"rust-base\"\ngrant_set = \"read\"\nkeep_failed = \"2h\"\n");
        assert_eq!(
            create_body(&from),
            json!({"persistent": true, "snapshot_expiry_ms": 7_200_000, "profile": "p", "grant_set": "read", "source": {"environment": "rust-base"}})
        );
        // killed_first (HS-360): the build's create alone; `[sandbox]` has no such default.
        let first = |v: &str| recipe(&format!("setup = \"setup.sh\"\nprofile = \"p\"\nkilled_first = {v}\n"));
        assert_eq!(create_body(&first("true"))["killed_first"], json!(true));
        assert!(create_body(&first("false")).get("killed_first").is_none(), "false is what no field says");
        assert_eq!(put_body(&first("true"), "b", digest)["sandbox"], json!({}), "the environment keeps none");
        assert_eq!(table("setup = \"setup.sh\"\nprofile = \"p\"\nkilled_first = \"yes\"\n"), ["recipe.toml: killed_first: true or false"]);
        assert_eq!(table("setup = \"setup.sh\"\nprofile = \"p\"\n[sandbox]\nkilled_first = true\n").len(), 1, "not a key of [sandbox]");
        // Each form of keep.
        let keep = |k: &str| put_body(&recipe(&format!("setup = \"setup.sh\"\nprofile = \"p\"\n[sandbox]\nkeep = {k}\n")), "b", digest)["sandbox"].clone();
        assert_eq!(keep("false"), json!({"persistent": false}));
        assert_eq!(keep("true"), json!({"persistent": true}));
        assert_eq!(keep("\"2d\""), json!({"persistent": true, "snapshot_expiry_ms": 172_800_000}));
        let sets = put_body(&recipe("setup = \"setup.sh\"\nprofile = \"p\"\n[sandbox]\ngrant_set = \"read\"\nvcpus = 4\ntimeout = \"1h\"\n"), "b", digest);
        assert_eq!(sets["sandbox"], json!({"grant_set": "read", "vcpus": 4, "timeout_ms": 3_600_000}));
        for body in [create_body(&docs), create_body(&from)] {
            for k in ["task", "env", "narrow"] {
                assert!(body.get(k).is_none());
            }
        }
    }

    #[test]
    fn save_line_carries_the_defaults() {
        let docs = recipe("setup = \"setup.sh\"\nprofile = \"deps-rust\"\n[sandbox]\nprofile = \"deps-rust\"\ngrants = []\nmem = \"1536M\"\nkeep = \"7d\"\n");
        assert_eq!(
            save_line("rust-web", "sw-dev-14", &docs.sandbox),
            "hostside environment save rust-web sw-dev-14 --profile deps-rust --mem 1536M --keep 7d"
        );
        let bare = Defaults::default();
        assert_eq!(save_line("e", "b", &bare), "hostside environment save e b");
        // `keep = false` is `--no-keep`, so finishing by hand loses nothing.
        let no = Defaults { keep: Keep::No, ..Defaults::default() };
        assert_eq!(save_line("e", "b", &no), "hostside environment save e b --no-keep");
        let all = Defaults {
            profile: Some("p".into()),
            allow: None,
            grants: Some(vec!["gh.read".into(), "gh.write".into()]),
            wants: None,
            grant_set: None,
            vcpus: Some(2),
            mem: Some(("1.5GiB".into(), 1536)),
            timeout: Some(("1h30m".into(), 5_400_000)),
            keep: Keep::Yes,
        };
        assert_eq!(
            save_line("e", "b", &all),
            "hostside environment save e b --profile p --vcpus 2 --mem 1.5GiB --timeout 1h30m --keep",
            "no list of capabilities: save takes none"
        );
        let set = Defaults { grant_set: Some("read".into()), ..Defaults::default() };
        assert_eq!(save_line("e", "b", &set), "hostside environment save e b");
        // A word a shell would read is quoted.
        let odd = Defaults { profile: Some("a b'c".into()), ..Defaults::default() };
        assert_eq!(save_line("e", "b", &odd), "hostside environment save e b --profile 'a b'\\''c'");
        // A `[sandbox]` list of one is finished by hand with one `--profile`: the default is then
        // `profile`, where the recipe's was `profiles` (the one re-keying).
        let lone = recipe("setup = \"setup.sh\"\nprofile = \"p\"\n[sandbox]\nprofiles = [\"q\"]\n");
        assert_eq!(save_line("e", "b", &lone.sandbox), "hostside environment save e b --profile q");
    }

    // --- the walk and the read, against real directories (review K2 to K9) ---

    fn root() -> bool {
        unsafe { libc::geteuid() == 0 }
    }

    fn lines_of(d: &Path) -> Vec<String> {
        match read(d, "x") {
            Ok(_) => vec![],
            Err(p) => p.into_iter().map(|l| l.replace(&d.display().to_string(), "DIR")).collect(),
        }
    }

    fn outside(content: &str) -> std::path::PathBuf {
        let o = scratch().join("outside");
        fs::write(&o, content).unwrap();
        o
    }

    /// K2: a file swapped for a symlink between the walk and the read is not followed.
    #[test]
    fn a_file_swapped_for_a_symlink_is_not_followed() {
        let d = scratch();
        v1(&d, 0o644, 0o755, "../setup.sh");
        let secret = outside(&SETUP.to_uppercase());
        let p = d.join("setup.sh");
        let r = read_with(&d, "x", &|path| {
            if path.ends_with("setup.sh") {
                fs::remove_file(&p).unwrap();
                symlink(&secret, &p).unwrap();
            }
        });
        assert_eq!(r.map(|_| ()).unwrap_err(), [format!("{}/setup.sh: changed while it was read; build again", d.display())]);
    }

    /// K2: a file swapped for a FIFO does not block the read.
    #[test]
    fn a_file_swapped_for_a_fifo_does_not_block() {
        let d = scratch();
        v1(&d, 0o644, 0o755, "../setup.sh");
        let p = d.join("setup.sh");
        let r = read_with(&d, "x", &|path| {
            if path.ends_with("setup.sh") {
                fs::remove_file(&p).unwrap();
                fifo(&p, 0o755);
            }
        });
        assert_eq!(r.map(|_| ()).unwrap_err(), [format!("{}/setup.sh: changed while it was read; build again", d.display())]);
    }

    /// K2: a directory swapped for a symlink between the walk and the read is not descended.
    #[test]
    fn a_directory_swapped_for_a_symlink_is_not_descended() {
        let d = scratch();
        v1(&d, 0o644, 0o755, "../setup.sh");
        put(&d, "sub/inner.txt", 0o644, "inside\n");
        let out = scratch().join("elsewhere");
        fs::create_dir(&out).unwrap();
        fs::write(out.join("inner.txt"), "xnside\n").unwrap();
        let sub = d.join("sub");
        let moved = d.join("sub-moved-away");
        let r = read_with(&d, "x", &|path| {
            if path.ends_with("sub/inner.txt") {
                fs::rename(&sub, &moved).unwrap();
                symlink(&out, &sub).unwrap();
            }
        });
        assert_eq!(r.map(|_| ()).unwrap_err(), [format!("{}/sub/inner.txt: changed while it was read; build again", d.display())]);
    }

    /// K3: the read takes the length from the handle: a file that grew, or came up short, while
    /// it was read is "changed while it was read".
    #[test]
    fn a_file_that_grows_or_comes_up_short_is_changed_while_it_was_read() {
        let e = f("a", 0o644, "");
        let mut sink = Sink::new().unwrap();
        let err = sink.from_reader(&e, 5, &mut std::io::Cursor::new(b"abcdefghij".to_vec()), None).unwrap_err();
        assert_eq!(err, "changed while it was read; build again");
        let mut sink = Sink::new().unwrap();
        let err = sink.from_reader(&e, 5, &mut std::io::Cursor::new(b"abc".to_vec()), None).unwrap_err();
        assert_eq!(err, "changed while it was read; build again");
        let mut sink = Sink::new().unwrap();
        assert_eq!(sink.from_reader(&e, 5, &mut std::io::Cursor::new(b"abcde".to_vec()), None), Ok(false));
    }

    /// K3: an unreadable file of a size no memory holds is its problem line, not an allocation.
    #[test]
    fn an_unreadable_sparse_file_is_a_line_and_not_an_abort() {
        if root() {
            return;
        }
        let d = scratch();
        v1(&d, 0o644, 0o755, "../setup.sh");
        put(&d, "big", 0o000, "");
        fs::OpenOptions::new().write(true).open(d.join("big")).ok();
        let f = fs::File::create(d.join("tmp-big")).unwrap();
        f.set_len(1 << 40).unwrap();
        drop(f);
        fs::rename(d.join("tmp-big"), d.join("big")).unwrap();
        fs::set_permissions(d.join("big"), fs::Permissions::from_mode(0o000)).unwrap();
        assert_eq!(lines_of(&d), ["DIR/big: Permission denied (os error 13)"]);
    }

    #[cfg(target_os = "linux")]
    fn peak_kib() -> u64 {
        let s = fs::read_to_string("/proc/self/status").unwrap();
        s.lines().find(|l| l.starts_with("VmHWM:")).and_then(|l| l.split_whitespace().nth(1)).and_then(|n| n.parse().ok()).unwrap()
    }

    /// K3, K7: a sparse file is read in pieces: memory is the packed size, not the file's.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_large_sparse_file_is_read_in_pieces() {
        const CHILD: &str = "HOSTSIDE_SPARSE_MEMORY_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "recipe::tests::a_large_sparse_file_is_read_in_pieces", "--nocapture"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(output.status.success(), "memory test child failed:\n{}\n{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
            assert!(String::from_utf8_lossy(&output.stdout).contains("running 1 test"), "memory test child did not run the test");
            return;
        }
        let d = scratch();
        v1(&d, 0o644, 0o755, "../setup.sh");
        let big = fs::File::create(d.join("big")).unwrap();
        big.set_len(64 << 20).unwrap();
        drop(big);
        let before = peak_kib();
        let (_, packed) = read(&d, "x").unwrap();
        let grew = peak_kib().saturating_sub(before);
        assert!(packed.tar_gz.len() < 8 << 20, "zeros pack small: {}", packed.tar_gz.len());
        assert!(grew < 32 << 10, "peak memory grew by {grew} KiB for a 64 MiB file");
    }

    /// K4: an error part-way through a listing is an error, as `list` reports it (a directory
    /// that cannot be opened is one too).
    #[test]
    fn an_unreadable_directory_is_one_line() {
        if root() {
            return;
        }
        let d = scratch();
        v1(&d, 0o644, 0o755, "../setup.sh");
        mkdir(&d, "locked", 0o000);
        let got = lines_of(&d);
        fs::set_permissions(d.join("locked"), fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(got, ["DIR/locked: Permission denied (os error 13)"]);
    }

    /// K5: an unreadable `recipe.toml`, or DIR, is one line of its own.
    #[test]
    fn an_unreadable_recipe_toml_or_dir_is_one_line() {
        if root() {
            return;
        }
        let d = scratch();
        v1(&d, 0o000, 0o755, "../setup.sh");
        assert_eq!(lines_of(&d), ["DIR/recipe.toml: Permission denied (os error 13)"]);
        let d = scratch();
        v1(&d, 0o644, 0o755, "../setup.sh");
        fs::set_permissions(&d, fs::Permissions::from_mode(0o000)).unwrap();
        let got = lines_of(&d);
        fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(got, ["DIR: Permission denied (os error 13)"]);
    }

    /// K6: a deep tree is read on a small stack.
    #[test]
    fn a_deep_tree_does_not_use_the_call_stack() {
        let d = scratch();
        let mut deep = d.clone();
        // As deep as a path given whole may be on a Mac (1,024 bytes).
        for _ in 0..if cfg!(target_os = "macos") { 400 } else { 1500 } {
            deep.push("a");
        }
        fs::create_dir_all(&deep).unwrap();
        let got = std::thread::Builder::new().stack_size(512 << 10).spawn(move || lines_of(&d)).unwrap().join().unwrap();
        assert_eq!(got, ["DIR/recipe.toml: not a regular file of the directory"]);
    }

    /// K9: a trailing slash on DIR does not double the slash in a line.
    #[test]
    fn a_trailing_slash_on_dir_is_not_doubled() {
        let d = scratch();
        v1(&d, 0o644, 0o755, "../setup.sh");
        symlink("/etc/passwd", d.join("abs")).unwrap();
        let with = std::path::PathBuf::from(format!("{}/", d.display()));
        let p = read(&with, "x").map(|_| ()).unwrap_err();
        assert_eq!(p, [format!("{}/abs: a symlink that leads out of the recipe directory", d.display())]);
        let f = scratch().join("file");
        fs::write(&f, "x").unwrap();
        assert_eq!(read(&f, "x").map(|_| ()).unwrap_err(), [format!("{}: not a directory", f.display())]);
    }

    /// K8: what the walk takes from a real directory.
    #[test]
    fn the_walk_takes_odd_names_modes_and_loops() {
        let d = scratch();
        v1(&d, 0o644, 0o755, "../setup.sh");
        put(&d, ".hidden", 0o600, "h");
        put(&d, "empty", 0o644, "");
        put(&d, "setgid", 0o2755, "g");
        put(&d, "sticky-file", 0o1644, "t");
        mkdir(&d, "sticky-dir", 0o1777);
        let odd = std::ffi::OsStr::from_bytes(b"odd-\xff-name");
        if ANY_BYTES_IN_NAMES {
            fs::write(d.join(odd), "o").unwrap();
        }
        mkdir(&d, "a", 0o755);
        symlink("..", d.join("a/loop")).unwrap();
        let sock = std::os::unix::net::UnixListener::bind(d.join("sock"));
        let (_, packed) = match read(&d, "x") {
            Ok(x) => x,
            Err(p) => {
                // The socket is refused; take it away and read again.
                assert_eq!(p, [format!("{}/sock: not a file, a directory or a symlink", d.display())]);
                drop(sock);
                fs::remove_file(d.join("sock")).unwrap();
                read(&d, "x").unwrap()
            }
        };
        let get = |p: &[u8]| packed.entries.iter().find(|e| e.path == p).unwrap_or_else(|| panic!("{}", String::from_utf8_lossy(p)));
        assert_eq!(get(b".hidden").mode, 0o600);
        assert_eq!(get(b"empty").kind, b'f');
        assert_eq!(get(b"setgid").mode, 0o755, "the setgid bit is not one of the nine");
        assert_eq!(get(b"sticky-file").mode, 0o644);
        assert_eq!(get(b"sticky-dir").mode, 0o777);
        if ANY_BYTES_IN_NAMES {
            assert_eq!(get(b"odd-\xff-name").kind, b'f');
        }
        assert_eq!(get(b"a/loop").content, b"..");
        // The loop is stored as a link and not followed: its digest is the same twice.
        assert_eq!(read(&d, "x").unwrap().1.digest, packed.digest);
    }

    /// K8: a socket in the directory is refused.
    #[test]
    fn a_socket_is_refused() {
        let d = scratch();
        v1(&d, 0o644, 0o755, "../setup.sh");
        let _s = std::os::unix::net::UnixListener::bind(d.join("sock")).unwrap();
        assert_eq!(lines_of(&d), ["DIR/sock: not a file, a directory or a symlink"]);
    }

    /// K8: the mtimes are not in the digest.
    #[test]
    fn an_mtime_is_not_in_the_digest() {
        let a = scratch();
        v1(&a, 0o644, 0o755, "../setup.sh");
        let b = scratch();
        v1(&b, 0o644, 0o755, "../setup.sh");
        let t = std::ffi::CString::new(b.join("setup.sh").as_os_str().as_bytes()).unwrap();
        let times = [libc::timespec { tv_sec: 1_000_000, tv_nsec: 0 }, libc::timespec { tv_sec: 1_000_000, tv_nsec: 0 }];
        assert_eq!(unsafe { libc::utimensat(libc::AT_FDCWD, t.as_ptr(), times.as_ptr(), 0) }, 0);
        assert_eq!(read(&a, "x").unwrap().1.digest, read(&b, "x").unwrap().1.digest);
    }

    /// K8: `recipe.toml` missing, a directory, not UTF-8; DIR a file.
    #[test]
    fn recipe_toml_that_is_not_a_file_of_text() {
        let nope = "DIR/recipe.toml: not a regular file of the directory";
        let d = scratch();
        put(&d, "setup.sh", 0o755, SETUP);
        assert_eq!(lines_of(&d), [nope]);
        let d = scratch();
        put(&d, "setup.sh", 0o755, SETUP);
        mkdir(&d, "recipe.toml", 0o755);
        assert_eq!(lines_of(&d), [nope]);
        let d = scratch();
        put(&d, "setup.sh", 0o755, SETUP);
        fs::write(d.join("recipe.toml"), b"setup = \"\xff\"").unwrap();
        assert_eq!(lines_of(&d), ["recipe.toml: not UTF-8 text"]);
        // The directory's own problems come before `recipe.toml`'s.
        let d = scratch();
        put(&d, "setup.sh", 0o755, SETUP);
        put(&d, "recipe.toml", 0o644, "setup = \"setup.sh\"\n");
        symlink("/etc/passwd", d.join("abs")).unwrap();
        assert_eq!(
            lines_of(&d),
            ["DIR/abs: a symlink that leads out of the recipe directory", "recipe.toml: profile: required: a profile of yours, such as \"deps-rust\" (or profiles, a list of them, or allow, a list of host names)"]
        );
    }

    /// K8: `setup`'s mode and place.
    #[test]
    fn setup_needs_its_owners_execute_bit_and_may_be_in_a_subdirectory() {
        let d = scratch();
        put(&d, "recipe.toml", 0o644, "setup = \"setup.sh\"\nprofile = \"p\"\n");
        put(&d, "setup.sh", 0o655, SETUP);
        assert_eq!(lines_of(&d), ["recipe.toml: setup: setup.sh is not executable by its owner (chmod u+x)"]);
        let d = scratch();
        put(&d, "recipe.toml", 0o644, "setup = \"scripts/setup.sh\"\nprofile = \"p\"\n");
        put(&d, "scripts/setup.sh", 0o700, SETUP);
        assert!(read(&d, "x").is_ok());
        // Unreadable: its own line only.
        if !root() {
            let d = scratch();
            put(&d, "recipe.toml", 0o644, "setup = \"setup.sh\"\nprofile = \"p\"\n");
            put(&d, "setup.sh", 0o000, SETUP);
            fs::set_permissions(d.join("setup.sh"), fs::Permissions::from_mode(0o000)).unwrap();
            assert_eq!(lines_of(&d), ["DIR/setup.sh: Permission denied (os error 13)"]);
        }
    }

    /// K8: the exact order of several problems.
    #[test]
    fn problems_come_in_the_walks_order_then_the_keys() {
        let all = table("setup = \"setup.sh\"\nprofile = 1\nvcpus = 0\nmem = 5\nfrob = 1\n[sandbox]\ndisk = \"1G\"\n");
        assert_eq!(
            all,
            [
                "recipe.toml: frob: not a key of a recipe",
                "recipe.toml: mem: a size is a string, such as \"1536M\"",
                "recipe.toml: profile: a string, a profile of yours, such as \"deps-rust\"",
                "recipe.toml: sandbox.disk: not a key of a recipe",
                "recipe.toml: vcpus: a whole number, 1 or more",
            ]
        );
        // After the keys: setup, then profile, then from.
        let last = table("profile = \"p\"\nsetup = \"nope\"\nfrom = \"Bad\"\n");
        assert_eq!(last.len(), 2, "{last:?}");
        assert!(last[0].starts_with("recipe.toml: setup:"), "{last:?}");
        assert!(last[1].starts_with("recipe.toml: from:"), "{last:?}");
    }

    /// HS-87: `profiles`, at the top and in `[sandbox]`: the broker's own words for checks 1 and 2,
    /// under the key's path, and nothing is asked of the broker.
    #[test]
    fn profile_lists_are_refused_in_the_brokers_words() {
        let top = |extra: &str| format!("setup = \"setup.sh\"\n{extra}\n");
        let sandbox = |extra: &str| format!("setup = \"setup.sh\"\nprofile = \"p\"\n[sandbox]\n{extra}\n");
        let nine = r#"["a","b","c","d","e","f","g","h","i"]"#;
        for (toml, want) in [
            (top("profile = \"a\"\nprofiles = [\"a\"]"), "recipe.toml: profiles: give profile or profiles, not both"),
            (top("profiles = \"a\""), "recipe.toml: profiles: must be an array of profile names"),
            (top("profiles = [\"a\", 1]"), "recipe.toml: profiles: must be an array of profile names"),
            (top("profiles = []"), "recipe.toml: profiles: names one to eight profiles"),
            (top(&format!("profiles = {nine}")), "recipe.toml: profiles: names one to eight profiles"),
            (top("profiles = [\"a\", \"b\", \"a\"]"), "recipe.toml: profiles: names \"a\" twice"),
            (sandbox("profile = \"a\"\nprofiles = [\"a\"]"), "recipe.toml: sandbox.profiles: give sandbox.profile or sandbox.profiles, not both"),
            (sandbox("profiles = \"a\""), "recipe.toml: sandbox.profiles: must be an array of profile names"),
            (sandbox("profiles = [1]"), "recipe.toml: sandbox.profiles: must be an array of profile names"),
            (sandbox("profiles = []"), "recipe.toml: sandbox.profiles: names one to eight profiles"),
            (sandbox(&format!("profiles = {nine}")), "recipe.toml: sandbox.profiles: names one to eight profiles"),
            (sandbox("profiles = [\"x\", \"x\"]"), "recipe.toml: sandbox.profiles: names \"x\" twice"),
            // One of the two is required at the top, and a list of one is a list.
            (top(""), "recipe.toml: profile: required: a profile of yours, such as \"deps-rust\" (or profiles, a list of them, or allow, a list of host names)"),
        ] {
            assert_eq!(table(&toml), [want], "{toml}");
        }
        // Eight is the most; a list of one and a list of two are fine.
        for ok in ["profiles = [\"a\"]", "profiles = [\"a\", \"b\"]", "profiles = [\"a\",\"b\",\"c\",\"d\",\"e\",\"f\",\"g\",\"h\"]"] {
            assert_eq!(table(&top(ok)), Vec::<String>::new(), "{ok}");
            assert_eq!(table(&sandbox(ok)), Vec::<String>::new(), "{ok}");
        }
        // Names are not judged here: a stand-alone profile, an unknown one and a name that is no name pass.
        assert_eq!(table(&top("profiles = [\"deny-all\", \"Not A Name\"]")), Vec::<String>::new());
        // In step 1's order: the keys sorted, "both" where grants with grant_set is (after the table's keys).
        let got = table("setup = \"setup.sh\"\nprofile = \"a\"\nprofiles = []\nvcpus = 0\n[sandbox]\nprofile = \"b\"\nprofiles = []\ndisk = \"1G\"\n");
        assert_eq!(
            got,
            [
                "recipe.toml: sandbox.disk: not a key of a recipe",
                "recipe.toml: sandbox.profiles: give sandbox.profile or sandbox.profiles, not both",
                "recipe.toml: vcpus: a whole number, 1 or more",
                "recipe.toml: profiles: give profile or profiles, not both",
            ]
        );
    }

    /// HS-87: what is sent, as the recipe wrote it.
    #[test]
    fn profile_lists_are_sent_as_written() {
        let one = recipe("setup = \"setup.sh\"\nprofile = \"p\"\n[sandbox]\nprofile = \"q\"\n");
        assert_eq!(create_body(&one)["profile"], json!("p"));
        assert!(create_body(&one).get("profiles").is_none());
        assert_eq!(put_body(&one, "b", "d")["sandbox"]["profile"], json!("q"));
        let two = recipe("setup = \"setup.sh\"\nprofiles = [\"github\", \"deps-rust\"]\n[sandbox]\nprofiles = [\"deps-rust\", \"github\"]\n");
        let b = create_body(&two);
        assert_eq!(b["profiles"], json!(["github", "deps-rust"]), "in the order given");
        assert!(b.get("profile").is_none());
        let p = put_body(&two, "b", "d");
        assert_eq!(p["sandbox"]["profiles"], json!(["deps-rust", "github"]));
        assert!(p["sandbox"].get("profile").is_none());
        // A list of one is sent as a list.
        let lone = recipe("setup = \"setup.sh\"\nprofiles = [\"p\"]\n[sandbox]\nprofiles = [\"q\"]\n");
        assert_eq!(create_body(&lone)["profiles"], json!(["p"]));
        assert!(create_body(&lone).get("profile").is_none());
        assert_eq!(put_body(&lone, "b", "d")["sandbox"]["profiles"], json!(["q"]));
        // The finish line names each with its own --profile.
        assert_eq!(
            save_line("e", "b", &two.sandbox),
            "hostside environment save e b --profile deps-rust --profile github"
        );
    }

    /// HS-158: `allow` at both levels: its shape, the one rule's words, and the three-way "required".
    #[test]
    fn allow_is_refused_in_the_brokers_words() {
        let top = |extra: &str| format!("setup = \"setup.sh\"\n{extra}\n");
        let sandbox = |extra: &str| format!("setup = \"setup.sh\"\nprofile = \"p\"\n[sandbox]\n{extra}\n");
        let shape = "must be an array of one or more host names";
        for (toml, want) in [
            (top("allow = \"a.example.com\""), format!("recipe.toml: allow: {shape}")),
            (top("allow = [1]"), format!("recipe.toml: allow: {shape}")),
            (top("allow = []"), format!("recipe.toml: allow: {shape}")),
            (sandbox("allow = \"a.example.com\""), format!("recipe.toml: sandbox.allow: {shape}")),
            (sandbox("allow = []"), format!("recipe.toml: sandbox.allow: {shape}")),
            (top("allow = [\"a.example.com\", \"localhost\", \"bad host\"]"), "recipe.toml: allow: \"localhost\" is not a host name or a *. entry (no_dot)".into()),
            (sandbox("allow = [\"*.*.example.com\"]"), "recipe.toml: sandbox.allow: \"*.*.example.com\" is not a host name or a *. entry (wildcard)".into()),
            (top("allow = [\"a.example.com.\"]"), "recipe.toml: allow: \"a.example.com.\" is not a host name or a *. entry (trailing_dot)".into()),
            (top("allow = [\"a.example.1com\"]"), "recipe.toml: allow: \"a.example.1com\" is not a host name or a *. entry (address_literal)".into()),
            (top("allow = [\"\"]"), "recipe.toml: allow: \"\" is not a host name or a *. entry (length_or_ascii)".into()),
            (sandbox("allow = [\"a.example.com\", \"[::1]\"]"), "recipe.toml: sandbox.allow: \"[::1]\" is not a host name or a *. entry (address_literal)".into()),
        ] {
            assert_eq!(table(&toml), [want.as_str()], "{toml}");
        }
        // The entry is shown as the broker shows it: lowercased, and cut at 80 characters.
        assert_eq!(table(&top("allow = [\"LocalHost\"]")), ["recipe.toml: allow: \"localhost\" is not a host name or a *. entry (no_dot)"]);
        let long = "x".repeat(300);
        assert_eq!(
            table(&sandbox(&format!("allow = [\"{long}\"]"))),
            [format!("recipe.toml: sandbox.allow: \"{}\"... is not a host name or a *. entry (length_or_ascii)", "x".repeat(80))]
        );
        // Good ones, each level: lowercased for the judging, kept as written (the broker lowercases).
        for ok in ["allow = [\"a.example.com\"]", "allow = [\"*.example.com\", \"b.example.com\"]", "allow = [\"API.Example.com\"]"] {
            assert_eq!(table(&top(ok)), Vec::<String>::new(), "{ok}");
            assert_eq!(table(&sandbox(ok)), Vec::<String>::new(), "{ok}");
        }
        // One of the three is enough at the top; none is the one required line.
        assert_eq!(table(&top("allow = [\"a.example.com\"]")), Vec::<String>::new(), "allow alone is a network");
        assert_eq!(table(&top("")), ["recipe.toml: profile: required: a profile of yours, such as \"deps-rust\" (or profiles, a list of them, or allow, a list of host names)"]);
        // A bad `allow` is its own line and not also "required".
        assert_eq!(table(&top("allow = []")), [format!("recipe.toml: allow: {shape}")]);
        // Not the first of the problems: in the keys' order, the table's keys sorted.
        assert_eq!(
            table(&top("allow = [\"x\"]\nvcpus = 0")),
            ["recipe.toml: allow: \"x\" is not a host name or a *. entry (no_dot)", "recipe.toml: vcpus: a whole number, 1 or more"]
        );
    }

    /// HS-158: what is sent: `allow` as written, alone or beside a profile, and the finish line.
    #[test]
    fn allow_is_sent_as_written() {
        let both = recipe("setup = \"setup.sh\"\nprofile = \"p\"\nallow = [\"b.example.com\", \"A.example.com\"]\n[sandbox]\nprofiles = [\"q\"]\nallow = [\"c.example.com\"]\n");
        let b = create_body(&both);
        assert_eq!((b["profile"].clone(), b["allow"].clone()), (json!("p"), json!(["b.example.com", "A.example.com"])), "in the order written");
        let p = put_body(&both, "b", "d");
        assert_eq!(p["sandbox"]["allow"], json!(["c.example.com"]));
        assert_eq!(p["sandbox"]["profiles"], json!(["q"]));
        assert_eq!(save_line("e", "b", &both.sandbox), "hostside environment save e b --profile q --allow c.example.com");
        // Alone at the top: no profile key at all, and no `[sandbox]` allow when it lists none.
        let alone = recipe("setup = \"setup.sh\"\nallow = [\"a.example.com\"]\n");
        let b = create_body(&alone);
        assert_eq!(b["allow"], json!(["a.example.com"]));
        assert!(b.get("profile").is_none() && b.get("profiles").is_none(), "{b}");
        assert!(put_body(&alone, "b", "d")["sandbox"].get("allow").is_none());
        assert_eq!(save_line("e", "b", &alone.sandbox), "hostside environment save e b");
        // `[sandbox]` alone, many: one --allow each, after the profiles.
        let own = recipe("setup = \"setup.sh\"\nprofile = \"p\"\n[sandbox]\nallow = [\"a.example.com\", \"*.b.example.com\"]\n");
        assert!(create_body(&own).get("allow").is_none(), "none listed at the top: none sent");
        assert_eq!(save_line("e", "b", &own.sandbox), "hostside environment save e b --allow a.example.com --allow '*.b.example.com'");
        // The hosts of the `--json` answer, as written, `[]` for a level that lists none.
        assert_eq!(hosts(&both), json!({"build": ["b.example.com", "A.example.com"], "sandbox": ["c.example.com"]}));
        assert_eq!(hosts(&alone), json!({"build": ["a.example.com"], "sandbox": []}));
        assert_eq!(hosts(&recipe("setup = \"setup.sh\"\nprofile = \"p\"\n")), json!({"build": [], "sandbox": []}));
    }

    /// K8: `[sandbox]` not a table, and the wrong types.
    #[test]
    fn sandbox_and_the_types() {
        let ok = "setup = \"setup.sh\"\nprofile = \"p\"\n";
        for (extra, want) in [
            ("sandbox = 1", "recipe.toml: sandbox: a table, [sandbox]"),
            ("[[sandbox]]\nmem = \"1G\"", "recipe.toml: sandbox: a table, [sandbox]"),
            ("grant_set = 1", "recipe.toml: grant_set: a string, a grant set of yours, such as \"read\""),
            ("[sandbox]\nprofile = 1", "recipe.toml: sandbox.profile: a string, a profile of yours, such as \"deps-rust\""),
            ("[sandbox]\ngrant_set = 1", "recipe.toml: sandbox.grant_set: a string, a grant set of yours, such as \"read\""),
            ("[sandbox]\nvcpus = \"2\"", "recipe.toml: sandbox.vcpus: a whole number, 1 or more"),
            ("[sandbox]\nmem = 512", "recipe.toml: sandbox.mem: a size is a string, such as \"1536M\""),
            ("[sandbox]\ntimeout = 5", "recipe.toml: sandbox.timeout: a duration is a string, such as \"20m\""),
            ("[sandbox]\ngrants = \"x\"", "recipe.toml: sandbox.grants: a list of strings, capability names ([] for none)"),
            ("keep_failed = \"0s\"", "recipe.toml: keep_failed: \"0s\": a duration must be more than zero"),
        ] {
            assert_eq!(table(&format!("{ok}{extra}\n")), [want], "{extra}");
        }
        // Duplicate keys and tables are TOML's own refusal, with its line.
        for dup in ["mem = \"1G\"\nmem = \"2G\"", "[sandbox]\nmem = \"1G\"\n[sandbox]\nmem = \"2G\""] {
            let got = table(&format!("{ok}{dup}\n"));
            assert_eq!(got.len(), 1, "{dup}");
            assert!(got[0].starts_with("recipe.toml: line "), "{got:?}");
        }
    }

    /// K8: an environment name's boundaries.
    #[test]
    fn environment_names() {
        let ok = ["a", "0", "a-", "a-b", &"a".repeat(40), &format!("1{}", "-".repeat(39))];
        for n in ok {
            assert!(is_environment_name(n), "{n}");
        }
        for n in ["", "-a", &"a".repeat(41), "A", "a_b", "a b", "é"] {
            assert!(!is_environment_name(n), "{n:?}");
        }
    }

    /// K8: the tar: long paths and link targets, owner 0, no names, modes of nine bits, and what
    /// the agent's validation takes (its own reader is `crates/agent`'s binary, not reachable from
    /// this crate: these are its rules, applied to our archive).
    #[test]
    fn the_tar_is_what_the_agent_takes() {
        let long_dir = "d".repeat(80);
        let long_name = format!("{long_dir}/{}", "n".repeat(80));
        let long_target = format!("{}/x", "t".repeat(150));
        let es = vec![
            d(&long_dir, 0o755),
            f(&long_name, 0o4755, "body"),
            l("a-link", &long_target),
            f("recipe.toml", 0o644, RECIPE),
        ];
        let mut es = es;
        es.sort_by(|a, b| a.path.cmp(&b.path));
        let gz = pack(&es).unwrap();
        let mut ar = tar::Archive::new(flate2::read::GzDecoder::new(gz.as_slice()));
        let mut n = 0;
        for e in ar.entries().unwrap() {
            let e = e.unwrap();
            n += 1;
            let h = e.header();
            assert_eq!((h.uid().unwrap(), h.gid().unwrap()), (0, 0));
            assert!(h.username().unwrap().unwrap_or("").is_empty() && h.groupname().unwrap().unwrap_or("").is_empty());
            assert!(h.mode().unwrap() <= 0o777, "{:o}", h.mode().unwrap());
            let path = e.path().unwrap().into_owned();
            assert!(!path.is_absolute() && path.starts_with(".recipe"), "{path:?}");
            assert!(path.components().all(|c| !matches!(c, Component::ParentDir)));
            match h.entry_type() {
                tar::EntryType::Regular | tar::EntryType::Directory => {}
                tar::EntryType::Symlink => {
                    let t = e.link_name().unwrap().unwrap().into_owned();
                    assert_eq!(t, Path::new(&long_target), "a long target survives");
                    assert!(!leads_out(&t, path.components().count() - 1));
                }
                other => panic!("{other:?} is not taken"),
            }
            if path.ends_with(&long_name) {
                assert_eq!(e.header().mode().unwrap(), 0o755, "the setuid bit is dropped");
            }
        }
        assert_eq!(n, es.len() + 1);
    }

    /// The line for a `recipe.toml` over the limit, whole.
    #[test]
    fn a_recipe_toml_over_a_mebibyte_is_one_line() {
        let d = scratch().join("rust-web");
        fs::create_dir(&d).unwrap();
        let big = fs::File::create(d.join("recipe.toml")).unwrap();
        big.set_len(2 << 20).unwrap();
        drop(big);
        assert_eq!(lines_of(&d), ["DIR/recipe.toml: too big for a recipe.toml (over 1 MiB)"]);
        let got = read(&d, "x").map(|_| ()).unwrap_err();
        assert_eq!(got, [format!("{}/recipe.toml: too big for a recipe.toml (over 1 MiB)", d.display())]);
    }

    /// `DIR` opens but its own listing fails: one line, and no `recipe.toml` line after it.
    #[test]
    fn a_failed_listing_of_dir_is_one_line() {
        let d = scratch();
        v1(&d, 0o644, 0o755, "../setup.sh");
        let failing = |_: RawFd| -> std::io::Result<Vec<Vec<u8>>> { Err(std::io::Error::from_raw_os_error(libc::EIO)) };
        let got = read_listing_with(&d, "x", &|_| {}, &failing, &Arc::new(AtomicBool::new(false))).map(|_| ()).unwrap_err();
        assert_eq!(got, [format!("{}: Input/output error (os error 5)", d.display())]);
        // A subdirectory's listing failing is its own line, and the rest is read.
        mkdir(&d, "sub", 0o755);
        put(&d, "sub/x", 0o644, "x");
        let sub_fails = |fd: RawFd| -> std::io::Result<Vec<Vec<u8>>> {
            let names = list(fd, &AtomicBool::new(false))?;
            if names.iter().any(|n| n == b"x") { Err(std::io::Error::from_raw_os_error(libc::EIO)) } else { Ok(names) }
        };
        let got = read_listing_with(&d, "x", &|_| {}, &sub_fails, &Arc::new(AtomicBool::new(false))).map(|_| ()).unwrap_err();
        assert_eq!(got, [format!("{}/sub: Input/output error (os error 5)", d.display())]);
    }

    /// K11: the lines of the directory are in the order of the walk, a file's read problems
    /// where the walk met the file.
    #[test]
    fn the_directory_lines_come_in_the_walks_order() {
        if root() {
            return;
        }
        let d = scratch();
        v1(&d, 0o644, 0o755, "../setup.sh");
        put(&d, "a/unreadable", 0o000, "x");
        fifo(&d.join("z"), 0o644);
        assert_eq!(lines_of(&d), ["DIR/a/unreadable: Permission denied (os error 13)", "DIR/z: not a file, a directory or a symlink"]);
        let d = scratch();
        v1(&d, 0o644, 0o755, "../setup.sh");
        put(&d, "a/b", 0o000, "x");
        put(&d, "a-b", 0o000, "x");
        assert_eq!(lines_of(&d), ["DIR/a/b: Permission denied (os error 13)", "DIR/a-b: Permission denied (os error 13)"]);
    }

    /// K12: the mode that is hashed and packed is the opened file's; setup's check sees it too.
    #[test]
    fn a_chmod_between_the_walk_and_the_read_is_one_mode_everywhere() {
        let d = scratch();
        v1(&d, 0o644, 0o755, "../setup.sh");
        let p = d.join("setup.sh");
        let r = read_with(&d, "x", &|path| {
            if path.ends_with("setup.sh") {
                fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
            }
        });
        assert_eq!(r.map(|_| ()).unwrap_err(), ["recipe.toml: setup: setup.sh is not executable by its owner (chmod u+x)"]);
        // The other way: not executable when walked, executable when read: taken, as executable.
        let d = scratch();
        v1(&d, 0o644, 0o644, "../setup.sh");
        let p = d.join("setup.sh");
        let (_, packed) = read_with(&d, "x", &|path| {
            if path.ends_with("setup.sh") {
                fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
            }
        })
        .unwrap();
        let entry = packed.entries.iter().find(|e| e.path == b"setup.sh").unwrap();
        assert_eq!(entry.mode, 0o755);
        let mut ar = tar::Archive::new(flate2::read::GzDecoder::new(packed.tar_gz.as_slice()));
        let mode = ar.entries().unwrap().map(|e| e.unwrap()).find(|e| e.path().unwrap().ends_with("setup.sh")).unwrap().header().mode().unwrap();
        assert_eq!(mode, 0o755);
        assert_eq!(packed.digest, read(&d, "x").unwrap().1.digest, "the digest is of that mode too");
    }

    fn big_toml(len: usize) -> std::path::PathBuf {
        let d = scratch();
        put(&d, "setup.sh", 0o755, SETUP);
        let head = "setup = \"setup.sh\"\nprofile = \"p\"\n# ";
        let pad = len - head.len() - 1;
        fs::write(d.join("recipe.toml"), format!("{head}{}\n", "x".repeat(pad))).unwrap();
        d
    }

    /// K13: a `recipe.toml` of exactly 1 MiB is taken, one byte over is refused, and a huge one
    /// is refused without being read.
    #[test]
    fn recipe_toml_at_and_over_the_limit() {
        assert!(read(&big_toml(1 << 20), "x").is_ok());
        assert_eq!(lines_of(&big_toml((1 << 20) + 1)), ["DIR/recipe.toml: too big for a recipe.toml (over 1 MiB)"]);
        let d = scratch();
        put(&d, "setup.sh", 0o755, SETUP);
        let f = fs::File::create(d.join("recipe.toml")).unwrap();
        f.set_len(10 << 30).unwrap();
        drop(f);
        let t0 = std::time::Instant::now();
        assert_eq!(lines_of(&d), ["DIR/recipe.toml: too big for a recipe.toml (over 1 MiB)"]);
        assert!(t0.elapsed() < std::time::Duration::from_secs(2), "refused before it was read: {:?}", t0.elapsed());
    }

    /// N13: the cancel flag is looked at by the walk, by a directory's listing and between files,
    /// each shown by what was not done once it is set: no timing, no signal.
    #[test]
    fn a_cancel_flag_stops_the_walk_the_listing_and_the_files() {
        use std::sync::atomic::AtomicUsize;
        let d = scratch();
        put(&d, "recipe.toml", 0o644, RECIPE);
        put(&d, "a", 0o644, "");
        put(&d, "b", 0o644, "");
        mkdir(&d, "sub", 0o755);
        let set = Arc::new(AtomicBool::new(true));
        // The walk: with the flag set at the start, no directory is listed.
        let listed = Arc::new(AtomicUsize::new(0));
        let n = listed.clone();
        let counting = move |fd: RawFd| {
            n.fetch_add(1, Ordering::SeqCst);
            list(fd, &AtomicBool::new(false))
        };
        let _ = read_listing_with(&d, "x", &|_| {}, &counting, &set);
        assert_eq!(listed.load(Ordering::SeqCst), 0, "the walk looked at the flag first");
        let clear = Arc::new(AtomicBool::new(false));
        let _ = read_listing_with(&d, "x", &|_| {}, &counting, &clear);
        assert!(listed.load(Ordering::SeqCst) >= 2, "and lists when it is not set");
        // The files: set while the first is about to be read, the second is not.
        let flag = Arc::new(AtomicBool::new(false));
        let met = AtomicUsize::new(0);
        let (f2, seen) = (flag.clone(), flag.clone());
        let between = |_: &Path| {
            met.fetch_add(1, Ordering::SeqCst);
            f2.store(true, Ordering::SeqCst);
        };
        let _ = read_listing_with(&d, "x", &between, &move |fd| list(fd, &seen), &flag);
        assert_eq!(met.load(Ordering::SeqCst), 1, "no file is opened once the flag is set");
        // One big directory: a flag set before the listing ends it, and a clear one lists all.
        let big = scratch();
        for i in 0..3000 {
            fs::write(big.join(format!("f{i}")), "").unwrap();
        }
        let fd = fs::File::open(&big).unwrap();
        assert_eq!(list(fd.as_raw_fd(), &AtomicBool::new(false)).unwrap().len(), 3000);
        assert_eq!(list(fd.as_raw_fd(), &AtomicBool::new(true)).unwrap_err().to_string(), "cancelled");
        // And through the reader: cancelled is `None`, whatever it found.
        assert!(read_cancellable(&big, "x", None, &set).is_none());
    }

    /// The `read` calls this process has made (`syscr`). One `pread` of an open /proc/self/io
    /// each time, so a call of this costs exactly one read, which a caller takes off.
    #[cfg(target_os = "linux")]
    fn syscr(f: &fs::File) -> u64 {
        use std::os::unix::fs::FileExt;
        let mut buf = [0u8; 512];
        let n = f.read_at(&mut buf, 0).unwrap();
        String::from_utf8_lossy(&buf[..n]).lines().find_map(|l| l.strip_prefix("syscr: ").and_then(|n| n.trim().parse().ok())).unwrap()
    }

    /// N7: a `recipe.toml` one byte over the limit is refused with no byte of it read, and one at
    /// the limit is read. The count is the process's own, so the check runs alone in a child.
    #[test]
    #[cfg(target_os = "linux")]
    fn an_oversized_recipe_toml_is_refused_with_no_bytes_read() {
        const CHILD: &str = "HS_RCHAR_CHILD";
        if let Ok(len) = std::env::var(CHILD) {
            // Only `recipe.toml`: any other file of the directory is read too.
            let d = scratch();
            fs::write(d.join("recipe.toml"), vec![b'#'; len.parse().unwrap()]).unwrap();
            let f = fs::File::open("/proc/self/io").unwrap();
            let before = syscr(&f);
            let got = lines_of(&d);
            println!("\nREADS {} {got:?}", syscr(&f) - before - 1);
            return;
        }
        let run = |len: usize| {
            let o = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "recipe::tests::an_oversized_recipe_toml_is_refused_with_no_bytes_read", "--nocapture", "--test-threads=1"])
                .env(CHILD, len.to_string())
                .output()
                .unwrap();
            let out = String::from_utf8_lossy(&o.stdout).into_owned();
            let line = out.lines().find(|l| l.starts_with("READS ")).unwrap_or_else(|| panic!("{out}")).to_string();
            let n: u64 = line.split(' ').nth(1).unwrap().parse().unwrap();
            (n, line)
        };
        let (over, line) = run((1 << 20) + 1);
        assert!(line.contains("too big for a recipe.toml (over 1 MiB)"), "{line}");
        assert_eq!(over, 0, "no read of it was made: {line}");
        let (at, _) = run(1 << 20);
        assert!(at > 0, "a file at the limit is read ({at})");
    }

    /// N6: the digest's order is the whole paths' bytes, unsigned, as the directory reader makes
    /// it: `z` (0x7a) comes before a name that starts 0xff, and the digest is the one framed
    /// here, apart from the code under test.
    #[test]
    fn the_readers_own_order_is_unsigned_bytes_and_its_digest_is_framed_as_the_page_says() {
        let d = scratch();
        put(&d, "recipe.toml", 0o644, RECIPE);
        put(&d, "setup.sh", 0o755, SETUP);
        put(&d, "z", 0o644, "zed\n");
        // Names the display escapes: the digest is of the bytes, never of the escaped text.
        put(&d, "n\nl", 0o644, "newline\n");
        put(&d, "t\tb", 0o644, "tab\n");
        put(&d, "b\\s", 0o644, "backslash\n");
        let high_name: &[u8] = if ANY_BYTES_IN_NAMES { b"\xffhigh" } else { b"\xf0\x9f\x98\x80high" };
        let high = OsStr::from_bytes(high_name);
        fs::write(d.join(high), "hi\n").unwrap();
        fs::set_permissions(d.join(high), fs::Permissions::from_mode(0o600)).unwrap();
        let (_, packed) = read(&d, "x").unwrap();
        let paths: Vec<&[u8]> = packed.entries.iter().map(|e| e.path.as_slice()).collect();
        assert_eq!(paths, [&b"b\\s"[..], b"n\nl", b"recipe.toml", b"setup.sh", b"t\tb", b"z", high_name]);
        // The page's framing: kind, mode (u16), path length (u64), path, content length (u64), content.
        let mut h = Sha256::new();
        for (path, mode, content) in [
            (&b"b\\s"[..], 0o644u16, &b"backslash\n"[..]),
            (b"n\nl", 0o644, b"newline\n"),
            (b"recipe.toml", 0o644, RECIPE.as_bytes()),
            (b"setup.sh", 0o755, SETUP.as_bytes()),
            (b"t\tb", 0o644, b"tab\n"),
            (b"z", 0o644, b"zed\n"),
            (high_name, 0o600, b"hi\n"),
        ] {
            h.update(b"f");
            h.update(mode.to_be_bytes());
            h.update((path.len() as u64).to_be_bytes());
            h.update(path);
            h.update((content.len() as u64).to_be_bytes());
            h.update(content);
        }
        let want: [u8; 32] = h.finalize().into();
        assert_eq!(packed.digest, want);
    }

    /// K14: a read that std retries is not a failure of the file.
    #[test]
    fn an_interrupted_read_that_is_retried_is_not_the_files_error() {
        struct Flaky(Vec<u8>, bool);
        impl Read for Flaky {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if !self.1 {
                    self.1 = true;
                    return Err(std::io::Error::from(std::io::ErrorKind::Interrupted));
                }
                let n = buf.len().min(self.0.len());
                buf[..n].copy_from_slice(&self.0[..n]);
                self.0.drain(..n);
                Ok(n)
            }
        }
        let e = f("a", 0o644, "");
        let mut sink = Sink::new().unwrap();
        assert_eq!(sink.from_reader(&e, 5, &mut Flaky(b"abcde".to_vec(), false), None), Ok(false));
        // A real error of the read is the file's.
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::from_raw_os_error(libc::EIO))
            }
        }
        let mut sink = Sink::new().unwrap();
        assert_eq!(sink.from_reader(&e, 5, &mut Broken, None), Err("Input/output error (os error 5)".to_string()));
        // The archive's own refusal of an entry is the archive's, not "changed".
        let bad = Entry { kind: b'f', mode: 0o644, path: b"a\0b".to_vec(), content: b"xx".to_vec(), mtime: 0 };
        let err = pack_entries(&[bad]).unwrap_err();
        assert!(err.starts_with("a\0b: ") && err.contains("nul"), "{err}");
    }

    /// K15, K16: an entry the archive refuses is an error, not a missing entry or a zero digest.
    #[test]
    fn an_entry_the_archive_refuses_is_an_error() {
        // The line carries the path once: the caller names it (`DIR/path: ...`).
        let bad = Entry { kind: b'd', mode: 0o755, path: b"a\0b".to_vec(), content: vec![], mtime: 0 };
        let mut sink = Sink::new().unwrap();
        let why = sink.try_other(&bad).unwrap_err();
        assert!(why.starts_with("the archive: ") && !why.contains('\0'), "{why:?}");
        let bad = Entry { kind: b'd', mode: 0o755, path: b"a\0b".to_vec(), content: vec![], mtime: 0 };
        assert!(digest_entries(std::slice::from_ref(&bad)).is_err());
        assert!(pack(&[bad]).is_err());
    }

    /// K16: a DIR of `/` does not give `//`; the hook gets the path's own bytes; a non-UTF-8 name
    /// and a non-UTF-8 link target are in the archive as they are.
    #[test]
    fn slashes_and_non_utf8_names_in_lines_and_in_the_archive() {
        assert_eq!(display("/", Path::new("recipe.toml")), "/recipe.toml");
        assert_eq!(display("/x", Path::new("recipe.toml")), "/x/recipe.toml");
        if !ANY_BYTES_IN_NAMES {
            return;
        }
        let d = scratch();
        v1(&d, 0o644, 0o755, "../setup.sh");
        let odd = OsStr::from_bytes(b"odd-\xff-name");
        fs::write(d.join(odd), "o").unwrap();
        symlink(OsStr::from_bytes(b"odd-\xff-name"), d.join("to-odd")).unwrap();
        let seen = std::cell::RefCell::new(Vec::new());
        let (_, packed) = read_with(&d, "x", &|path| seen.borrow_mut().push(path.as_os_str().as_bytes().to_vec())).unwrap();
        assert!(seen.borrow().iter().any(|p| p.ends_with(b"odd-\xff-name")), "the hook gets the real bytes");
        let mut ar = tar::Archive::new(flate2::read::GzDecoder::new(packed.tar_gz.as_slice()));
        let mut names = Vec::new();
        let mut target = None;
        for e in ar.entries().unwrap() {
            let e = e.unwrap();
            names.push(e.path_bytes().into_owned());
            if e.path_bytes().ends_with(b"to-odd") {
                target = e.link_name_bytes().map(|t| t.into_owned());
            }
        }
        assert!(names.iter().any(|n| n.ends_with(b"odd-\xff-name")), "the name is in the tar as it is");
        assert_eq!(target.as_deref(), Some(b"odd-\xff-name".as_slice()));
    }

    /// The too-big line is a read problem like the others: at `recipe.toml`'s place in the walk.
    #[test]
    fn the_too_big_line_is_at_recipe_tomls_place_in_the_walk() {
        if root() {
            return;
        }
        let d = big_toml((1 << 20) + 1);
        put(&d, "a/unreadable", 0o000, "x");
        fifo(&d.join("z"), 0o644);
        assert_eq!(
            lines_of(&d),
            [
                "DIR/a/unreadable: Permission denied (os error 13)",
                "DIR/recipe.toml: too big for a recipe.toml (over 1 MiB)",
                "DIR/z: not a file, a directory or a symlink",
            ]
        );
    }

    // --- include and name ---

    /// `recipe.toml` and `setup.sh` of an include recipe, in a fresh directory.
    fn include_recipe(list: &str) -> std::path::PathBuf {
        let r = scratch().join("recipe");
        fs::create_dir(&r).unwrap();
        put(&r, "recipe.toml", 0o644, &format!("setup = \"setup.sh\"\nprofile = \"deps-apt\"\ninclude = {list}\n"));
        put(&r, "setup.sh", 0o755, SETUP);
        r
    }

    /// A source directory: two manifests at the top, two crates, a source file nothing includes.
    fn source_dir() -> std::path::PathBuf {
        let s = scratch().join("src");
        fs::create_dir(&s).unwrap();
        put(&s, "Cargo.toml", 0o644, "[workspace]\n");
        put(&s, "Cargo.lock", 0o640, "lock\n");
        mkdir(&s, "crates", 0o755);
        put(&s, "crates/a/Cargo.toml", 0o644, "a\n");
        put(&s, "crates/a/src/lib.rs", 0o644, "fn a() {}\n");
        put(&s, "crates/b/Cargo.toml", 0o600, "b\n");
        s
    }

    fn read_from(dir: &Path, source: Option<&Path>) -> Result<(Recipe, Packed), Vec<String>> {
        let flag = Arc::new(AtomicBool::new(false));
        let seen = flag.clone();
        read_listing_from(dir, "x", source.map(Source::Given), &|_| {}, &move |fd| list(fd, &seen), &flag)
    }

    /// The index judges regular files only: a directory holding tracked files, and a link git
    /// does not track, are refused by their kind as they were, not called untracked.
    #[test]
    fn checkout_includes_refuse_a_directory_and_a_link_by_kind() {
        let s = source_dir();
        assert!(git_ok(&s, &["init", "-q"]));
        put(&s, "crates/a/Cargo.toml", 0o644, "[package]\n");
        assert!(git_ok(&s, &["add", "crates/a/Cargo.toml"]));
        std::os::unix::fs::symlink("crates/a/Cargo.toml", s.join("link.toml")).unwrap();
        let lines = read_from(&include_recipe("[\"crates\"]"), Some(&s)).unwrap_err();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].ends_with("which is a directory, not a regular file"), "{lines:?}");
        let lines = read_from(&include_recipe("[\"link.toml\"]"), Some(&s)).unwrap_err();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].ends_with("which is a symlink, not a regular file"), "{lines:?}");
        // A wildcard that meets the untracked link refuses by its kind too, as it did before.
        let lines = read_from(&include_recipe("[\"*.toml\"]"), Some(&s)).unwrap_err();
        assert!(lines.iter().any(|l| l.ends_with("which is a symlink, not a regular file")), "{lines:?}");
    }

    /// What a checkout's names do to a line: a hostile directory name is said escaped, with no
    /// raw character and no second escaping, and a missing `include` is said with the source's
    /// path as it is.
    #[test]
    fn a_directory_name_with_a_bidi_override_and_a_missing_include_are_escaped() {
        let s = source_dir();
        assert!(git_ok(&s, &["init", "-q"]));
        mkdir(&s, "d\u{202e}", 0o755);
        let lines = read_from(&include_recipe("[\"d\\u202e\"]"), Some(&s)).unwrap_err();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("\\u{202e}"), "the name is reported, escaped: {lines:?}");
        assert!(lines.iter().all(|l| !l.contains('\u{202e}')), "no raw bidi override reaches a line: {lines:?}");
        assert!(lines.iter().all(|l| !l.contains("\\\\")), "nothing is escaped twice: {lines:?}");
        // A recipe with no `include` reads nothing from a source it was given one of, and says
        // so with the source's path, as it is written.
        let r = scratch().join("no-include");
        fs::create_dir(&r).unwrap();
        put(&r, "recipe.toml", 0o644, "setup = \"setup.sh\"\nprofile = \"deps-apt\"\n");
        put(&r, "setup.sh", 0o755, SETUP);
        assert_eq!(
            read_from(&r, Some(&s)).unwrap_err(),
            [format!("--source {}: recipe.toml has no include, so no file is read from there", s.display())],
        );
    }

    /// A file name with a C1 control is said escaped, and a plain name with a space stays
    /// itself: a path a person may copy is its own while it is printable ASCII.
    #[test]
    fn a_file_name_with_a_c1_control_is_escaped_and_a_plain_name_stays_itself() {
        let s = source_dir();
        assert!(git_ok(&s, &["init", "-q"]));
        symlink("Cargo.toml", s.join("x\u{9b}.toml")).unwrap();
        assert!(git_ok(&s, &["add", "x\u{9b}.toml"]));
        let lines = read_from(&include_recipe("[\"x\\u009b.toml\"]"), Some(&s)).unwrap_err();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("\\u{9b}"), "the name is reported, escaped: {lines:?}");
        assert!(lines.iter().all(|l| !l.contains('\u{9b}')), "no raw C1 control reaches a line: {lines:?}");
        assert!(lines.iter().all(|l| !l.contains("\\\\")), "nothing is escaped twice: {lines:?}");
        symlink("Cargo.toml", s.join("a b.toml")).unwrap();
        assert!(git_ok(&s, &["add", "a b.toml"]));
        let lines = read_from(&include_recipe("[\"a b.toml\"]"), Some(&s)).unwrap_err();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains(&format!("{}, which is a symlink", s.join("a b.toml").display())), "a plain name with a space is said as it is: {lines:?}");
    }

    /// A word of recipe.toml said in quotes is ASCII alone, whatever its script: `{:?}` would
    /// leave right-to-left letters as they are.
    #[test]
    fn a_quoted_word_of_the_recipe_is_ascii_alone() {
        let word = r#"b\u001b\u05d0\u00e9\\x\"y"#;
        for (line, key) in [("allow = [\"W\"]", "allow"), ("include = [\"/W\"]", "include"), ("profiles = [\"W\", \"W\"]", "profiles"), ("mem = \"W\"", "mem"), ("timeout = \"W\"", "timeout")] {
            let r = scratch().join(format!("quoted-{key}"));
            fs::create_dir(&r).unwrap();
            put(&r, "setup.sh", 0o755, SETUP);
            put(&r, "recipe.toml", 0o644, &format!("setup = \"setup.sh\"\n{}\n", line.replace('W', word)));
            let lines = read_from(&r, None).unwrap_err();
            assert!(lines.iter().any(|l| l.contains(r#"b\x1B\u{5d0}\u{e9}\\x\"y""#) || l.contains(r#"b\x1b\u{5d0}\u{e9}\\x\"y""#)), "{key}: {lines:?}");
            assert!(lines.iter().all(|l| l.bytes().all(|b| (0x20..0x7f).contains(&b))), "{key}: {lines:?}");
        }
    }

    /// A name that is not UTF-8 is said with its bytes, `\xNN` each, not lost to a
    /// replacement character.
    #[test]
    fn a_name_that_is_not_utf8_is_said_with_its_bytes() {
        if !ANY_BYTES_IN_NAMES {
            return;
        }
        let s = source_dir();
        assert!(git_ok(&s, &["init", "-q"]));
        let raw = OsStr::from_bytes(b"bad\xff.toml");
        symlink("Cargo.toml", s.join(raw)).unwrap();
        assert!(std::process::Command::new("git").arg("-C").arg(&s).arg("add").arg(raw).status().unwrap().success());
        let lines = read_from(&include_recipe("[\"*.toml\"]"), Some(&s)).unwrap_err();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("bad\\xFF.toml"), "the name is reported with its bytes: {lines:?}");
        assert!(lines.iter().all(|l| !l.contains('\u{fffd}')), "no replacement character stands in for the bytes: {lines:?}");
        assert!(lines.iter().all(|l| !l.contains("\\\\")), "nothing is escaped twice: {lines:?}");
    }

    #[test]
    fn checkout_includes_only_index_paths_and_reads_working_bytes() {
        let s = source_dir();
        assert!(git_ok(&s, &["init", "-q"]));
        put(&s, ".gitignore", 0o644, ".env\n");
        put(&s, ".env", 0o644, "secret\n");
        put(&s, "untracked.txt", 0o644, "private\n");
        put(&s, "tracked.txt", 0o644, "original\n");
        assert!(git_ok(&s, &["add", "tracked.txt"]));
        for name in [".env", "untracked.txt"] {
            let r = include_recipe(&format!("[{name:?}]"));
            let lines = read_from(&r, Some(&s)).unwrap_err();
            assert_eq!(lines, [format!("recipe.toml: include: {} exists and git does not track it; a recipe reads only tracked files from a checkout (git add it, or copy it in yourself with hostside cp)", s.join(name).display())]);
        }
        let r = include_recipe("[\"*.txt\"]");
        let (_, first) = read_from(&r, Some(&s)).unwrap();
        assert_eq!(first.included, ["deps/tracked.txt"]);
        put(&s, "tracked.txt", 0o644, "edited\n");
        let (_, edited) = read_from(&r, Some(&s)).unwrap();
        assert_ne!(first.digest, edited.digest);
        let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(edited.tar_gz.as_slice()));
        let mut bytes = String::new();
        for entry in archive.entries().unwrap() {
            let mut entry = entry.unwrap();
            if entry.path().unwrap().ends_with("deps/tracked.txt") { entry.read_to_string(&mut bytes).unwrap(); }
        }
        assert_eq!(bytes, "edited\n");
        assert!(git_ok(&s, &["add", "untracked.txt"]));
        assert_eq!(read_from(&r, Some(&s)).unwrap().1.included, ["deps/tracked.txt", "deps/untracked.txt"]);
        let nested = s.join("nested");
        fs::create_dir_all(&nested).unwrap();
        assert!(git_ok(&nested, &["init", "-q"]));
        put(&nested, "inside.txt", 0o644, "nested\n");
        assert!(git_ok(&nested, &["add", "inside.txt"]));
        assert!(git_ok(&nested, &["-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-qm", "nested"]));
        assert!(git_ok(&s, &["add", "nested"])); // A gitlink, not its contents.
        let r = include_recipe("[\"**/*.txt\"]");
        assert_eq!(read_from(&r, Some(&s)).unwrap().1.included, ["deps/tracked.txt", "deps/untracked.txt"]);
        if ANY_BYTES_IN_NAMES {
            let raw = OsStr::from_bytes(b"raw-\xff.txt");
            fs::write(s.join(raw), "raw\n").unwrap();
            assert!(std::process::Command::new("git").arg("-C").arg(&s).arg("add").arg(raw).status().unwrap().success());
            let packed = read_from(&r, Some(&s)).unwrap().1;
            assert!(packed.entries.iter().any(|e| e.path == b"deps/raw-\xff.txt"));
        }
        put(&s, "crates/a/new.txt", 0o644, "subdirectory\n");
        assert!(git_ok(&s, &["add", "crates/a/new.txt"]));
        let r = include_recipe("[\"*.txt\"]");
        assert_eq!(read_from(&r, Some(&s.join("crates/a"))).unwrap().1.included, ["deps/new.txt"]);
        symlink("tracked.txt", s.join("link.txt")).unwrap();
        assert!(git_ok(&s, &["add", "link.txt"]));
        let r = include_recipe("[\"link.txt\"]");
        assert!(read_from(&r, Some(&s)).unwrap_err()[0].contains("which is a symlink"));
        let r = include_recipe("[\"crates/*/Cargo.toml\"]");
        assert!(read_from(&r, Some(&s)).unwrap_err()[0].contains("matches no file"));
    }

    #[test]
    fn question_marks_and_brackets_are_literal_in_checkout_includes() {
        let s = source_dir();
        assert!(git_ok(&s, &["init", "-q"]));
        for name in ["tracked?.txt", "tracked[a].txt"] {
            put(&s, name, 0o644, "tracked\n");
            assert!(git_ok(&s, &["--literal-pathspecs", "add", name]));
            let r = include_recipe(&format!("[{name:?}]"));
            assert_eq!(read_from(&r, Some(&s)).unwrap().1.included, [format!("deps/{name}")]);
        }
        for name in ["loose?.txt", "loose[a].txt"] {
            put(&s, name, 0o644, "untracked\n");
            let r = include_recipe(&format!("[{name:?}]"));
            assert_eq!(read_from(&r, Some(&s)).unwrap_err(), [format!("recipe.toml: include: {} exists and git does not track it; a recipe reads only tracked files from a checkout (git add it, or copy it in yourself with hostside cp)", s.join(name).display())]);
        }
    }

    fn include_lines(dir: &Path, source: Option<&Path>) -> Vec<String> {
        let shown = [(dir.display().to_string(), "R"), (source.map(|s| s.display().to_string()).unwrap_or_default(), "S")];
        read_from(dir, source).map(|_| ()).unwrap_err().into_iter().map(|mut l| {
            for (path, short) in &shown {
                if !path.is_empty() {
                    l = l.replace(path.as_str(), short);
                }
            }
            l
        }).collect()
    }

    const MANIFESTS: &str = "[\"Cargo.toml\", \"Cargo.lock\", \"crates/*/Cargo.toml\"]";

    /// The digest of a recipe with an `include` is that of the directory a person would have made
    /// by copying the same files into `deps/` first.
    #[test]
    fn an_included_recipe_has_the_digest_of_a_hand_made_deps() {
        let (r, s) = (include_recipe(MANIFESTS), source_dir());
        let (recipe, packed) = read_from(&r, Some(&s)).unwrap();
        assert_eq!(recipe.include, ["Cargo.toml", "Cargo.lock", "crates/*/Cargo.toml"]);
        let toml = format!("setup = \"setup.sh\"\nprofile = \"deps-apt\"\ninclude = {MANIFESTS}\n");
        let mut by_hand = vec![
            f("recipe.toml", 0o644, &toml),
            f("setup.sh", 0o755, SETUP),
            d("deps", 0o755),
            f("deps/Cargo.toml", 0o644, "[workspace]\n"),
            f("deps/Cargo.lock", 0o644, "lock\n"),
            d("deps/crates", 0o755),
            d("deps/crates/a", 0o755),
            f("deps/crates/a/Cargo.toml", 0o644, "a\n"),
            d("deps/crates/b", 0o755),
            f("deps/crates/b/Cargo.toml", 0o644, "b\n"),
        ];
        by_hand.sort_by(|a, b| a.path.cmp(&b.path));
        assert_eq!(hex(&packed.digest), hx(&by_hand));
        assert_eq!(packed.included, ["deps/Cargo.lock", "deps/Cargo.toml", "deps/crates/a/Cargo.toml", "deps/crates/b/Cargo.toml"]);
        // The upload holds them at `.recipe/deps/...`, with their own modes and bytes; the
        // recipe directory itself is not written to.
        let mut got = std::collections::BTreeMap::new();
        for e in tar::Archive::new(flate2::read::GzDecoder::new(packed.tar_gz.as_slice())).entries().unwrap() {
            let mut e = e.unwrap();
            let name = e.path().unwrap().display().to_string();
            let mut body = String::new();
            e.read_to_string(&mut body).unwrap();
            got.insert(name, (e.header().mode().unwrap() & 0o777, body));
        }
        assert_eq!(got[".recipe/deps/crates/b/Cargo.toml"], (0o644, "b\n".to_string()), "git's modes, not the source's 0600");
        assert_eq!(got[".recipe/deps/Cargo.lock"], (0o644, "lock\n".to_string()));
        assert!(!got.contains_key(".recipe/deps/crates/a/src/lib.rs"));
        assert!(!r.join("deps").exists(), "the recipe directory is not written to");
        // The same files, taken from the source whatever the order of the patterns.
        let r2 = include_recipe("[\"crates/*/Cargo.toml\", \"Cargo.lock\", \"Cargo.toml\"]");
        let (_, again) = read_from(&r2, Some(&s)).unwrap();
        assert_eq!(again.included, packed.included);
    }

    /// A recipe with no `include` reads as it always did: V1's digest, nothing under `deps/`.
    #[test]
    fn a_recipe_without_include_is_read_as_before() {
        let d1 = scratch().join("v1");
        fs::create_dir(&d1).unwrap();
        v1(&d1, 0o644, 0o755, "../setup.sh");
        let (r, packed) = read_from(&d1, None).unwrap();
        assert!(r.include.is_empty() && r.name.is_none());
        assert_eq!(hex(&packed.digest), "369b72807037306b763f101e6e0ce70bc46cb04491998ee95ab0fabf559a2899");
        assert!(packed.included.is_empty());
        // `deps` is the recipe's own then, as any name is.
        put(&d1, "deps/x", 0o644, "1");
        assert!(read_from(&d1, None).is_ok());
        // A source is refused for a recipe that would read nothing from it.
        let s = source_dir();
        let d2 = scratch().join("v1");
        fs::create_dir(&d2).unwrap();
        v1(&d2, 0o644, 0o755, "../setup.sh");
        assert_eq!(include_lines(&d2, Some(&s)), ["--source S: recipe.toml has no include, so no file is read from there"]);
    }

    #[test]
    fn include_refuses_what_it_cannot_take() {
        let s = source_dir();
        // A pattern with a file in none of its places.
        let r = include_recipe("[\"Cargo.toml\", \"vendor/*/Cargo.toml\"]");
        assert_eq!(include_lines(&r, Some(&s)), ["recipe.toml: include: \"vendor/*/Cargo.toml\" matches no file in S"]);
        // A match that is a directory, and one that is a symlink.
        let r = include_recipe("[\"crates/*\"]");
        assert_eq!(
            include_lines(&r, Some(&s)),
            ["recipe.toml: include: \"crates/*\" matches S/crates/a, which is a directory, not a regular file", "recipe.toml: include: \"crates/*\" matches S/crates/b, which is a directory, not a regular file"]
        );
        symlink("Cargo.toml", s.join("link.toml")).unwrap();
        let r = include_recipe("[\"link.toml\"]");
        assert_eq!(include_lines(&r, Some(&s)), ["recipe.toml: include: \"link.toml\" matches S/link.toml, which is a symlink, not a regular file"]);
        // A symlink to a directory is not walked through.
        symlink("crates", s.join("via")).unwrap();
        let r = include_recipe("[\"via/*/Cargo.toml\"]");
        assert_eq!(include_lines(&r, Some(&s)), ["recipe.toml: include: \"via/*/Cargo.toml\" matches no file in S"]);
        // The recipe's own `deps`.
        let r = include_recipe("[\"Cargo.toml\"]");
        put(&r, "deps/x", 0o644, "1");
        assert_eq!(include_lines(&r, Some(&s)), ["R/deps: the recipe directory has its own deps; with include, deps/ is where the included files go"]);
        // A source that is not a directory, or not there.
        let r = include_recipe("[\"Cargo.toml\"]");
        assert_eq!(include_lines(&r, Some(&s.join("Cargo.toml"))), ["S: not a directory"]);
        assert!(include_lines(&r, Some(&s.join("nope")))[0].starts_with("S: No such file or directory"));
        // A bad pattern is refused when the recipe is parsed, naming it, and nothing is walked.
        let r = include_recipe("[\"../Cargo.toml\"]");
        assert_eq!(include_lines(&r, Some(&s)), ["recipe.toml: include: \"../Cargo.toml\" has a .. part: a pattern stays inside the source directory"]);
    }

    /// No source given and no git checkout above the recipe: the line names `--source`.
    #[test]
    fn include_without_a_checkout_names_source() {
        let r = include_recipe("[\"Cargo.toml\"]");
        // TMPDIR is not inside a checkout here (the tests run with a short TMPDIR), but a
        // developer's may be: skip when it is.
        if checkout_top(&r).is_ok() {
            return;
        }
        let lines = include_lines(&r, None);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0], "recipe.toml: include: R/recipe is not in a git checkout; give --source DIR".replace("R/recipe", &r.display().to_string()).replace(&r.display().to_string(), "R"));
    }

    /// With no source given, a recipe's files are read from the top of the checkout that holds it.
    #[test]
    fn include_defaults_to_the_top_of_the_checkout() {
        let top = scratch().join("repo");
        fs::create_dir(&top).unwrap();
        let git = |args: &[&str]| {
            let o = std::process::Command::new("git").arg("-C").arg(&top).args(args).output();
            matches!(o, Ok(o) if o.status.success())
        };
        if !git(&["init", "-q"]) {
            return;
        }
        put(&top, "Cargo.toml", 0o644, "[workspace]\n");
        assert!(git(&["add", "Cargo.toml"]));
        let r = top.join(".hostside/env");
        fs::create_dir_all(&r).unwrap();
        put(&r, "recipe.toml", 0o644, "setup = \"setup.sh\"\nprofile = \"deps-apt\"\ninclude = [\"Cargo.toml\"]\n");
        put(&r, "setup.sh", 0o755, SETUP);
        let (_, packed) = read_from(&r, None).unwrap();
        assert_eq!(packed.included, ["deps/Cargo.toml"]);
        // And the checkout's own `.git` is never entered, even by a `**`.
        put(&top, ".git/Cargo.toml", 0o644, "not me");
        put(&top, "sub/deeper/Cargo.toml", 0o644, "me");
        assert!(git(&["add", "sub/deeper/Cargo.toml"]));
        put(&top, "sub/.git/Cargo.toml", 0o644, "not me");
        put(&r, "recipe.toml", 0o644, "setup = \"setup.sh\"\nprofile = \"deps-apt\"\ninclude = [\"**/Cargo.toml\"]\n");
        let (_, packed) = read_from(&r, None).unwrap();
        assert_eq!(packed.included, ["deps/Cargo.toml", "deps/sub/deeper/Cargo.toml"]);
    }

    /// A recipe directory is opened without following a symbolic link anywhere in its path as
    /// written (item 9): a link as the last component, a middle one, a checkout's `.hostside`, an
    /// absolute path through a link, `/proc/self/fd/N/...`, a link inside a nested checkout; `..`
    /// is taken physically; a recipe directory read as itself never takes a `.git`.
    #[test]
    fn a_recipe_directory_is_not_reached_through_a_symbolic_link() {
        let top = scratch().join("linked");
        fs::create_dir(&top).unwrap();
        put(&top, "recipe.toml", 0o644, "setup = \"setup.sh\"\nprofile = \"deps-apt\"\n");
        put(&top, "setup.sh", 0o755, SETUP);
        put(&top, ".env", 0o644, "ignored\n");
        put(&top, "notes.txt", 0o644, "untracked\n");
        put(&top, ".git/config", 0o644, "[remote \"origin\"]\n");
        put(&top, "real/env/recipe.toml", 0o644, "setup = \"setup.sh\"\nprofile = \"deps-apt\"\n");
        put(&top, "real/env/setup.sh", 0o755, SETUP);
        let refused = |given: std::path::PathBuf, link: &str| {
            let lines = read_from(&given, None).unwrap_err();
            assert_eq!(lines.len(), 1, "{given:?}: {lines:?}");
            assert!(lines[0].contains(&format!("{link} is a symbolic link; a recipe directory is not reached through a symbolic link")), "{given:?}: {lines:?}");
        };
        // The last component: a checkout's `.hostside/env -> ..`, with any tail.
        fs::create_dir(top.join(".hostside")).unwrap();
        std::os::unix::fs::symlink("..", top.join(".hostside/env")).unwrap();
        refused(top.join(".hostside/env"), ".hostside/env");
        for tail in ["/", "//", "/.", "/../.hostside/env"] {
            refused(std::path::PathBuf::from(format!("{}{tail}", top.join(".hostside/env").display())), ".hostside/env");
        }
        // A middle component: `.hostside` itself a link, with a real `env` under its target.
        fs::remove_file(top.join(".hostside/env")).unwrap();
        fs::remove_dir(top.join(".hostside")).unwrap();
        std::os::unix::fs::symlink("real", top.join(".hostside")).unwrap();
        refused(top.join(".hostside/env"), ".hostside");
        // An absolute path through a link of the person's, above the directory.
        let mine = scratch().join("mine-link");
        std::os::unix::fs::symlink(&top, &mine).unwrap();
        refused(mine.join("real/env"), "mine-link");
        // A link inside a nested checkout is a link like any other.
        put(&top, "sub/.git/config", 0o644, "x");
        std::os::unix::fs::symlink("../real/env", top.join("sub/link")).unwrap();
        refused(top.join("sub/link"), "sub/link");
        // `..` is taken physically and crosses no link; the directory as written is read.
        assert!(read_from(&top.join("sub/../real/env"), None).is_ok());
        assert!(read_from(&top.join("real/env"), None).is_ok());
        // A magic link: `/proc/self` is a link, so `/proc/self/fd/N/...` is refused.
        #[cfg(target_os = "linux")]
        {
            let d = fs::File::open(top.join("real")).unwrap();
            refused(std::path::PathBuf::from(format!("/proc/self/fd/{}/env", d.as_raw_fd())), "/proc/self");
        }
        // The top, named as itself: read, without `.git`.
        let (_, packed) = read_from(&top, None).unwrap();
        let paths: Vec<&[u8]> = packed.entries.iter().map(|e| e.path.as_slice()).collect();
        assert!(!paths.iter().any(|p| p.starts_with(b".git")), "{paths:?}");
        assert!(paths.contains(&&b"notes.txt"[..]), "what the person named is read: {paths:?}");
    }

    /// A repository whose `core.worktree` names another directory is not the checkout of the
    /// directory holding its `.git` (an outside review): neither a directory beside it nor an
    /// enclosing checkout of the person's is taken as the include source.
    #[test]
    fn a_repository_naming_another_work_tree_is_not_a_checkout_of_its_directory() {
        let base = scratch().join("worktree-redirect");
        let git = |dir: &Path, args: &[&str]| std::process::Command::new("git").arg("-C").arg(dir).args(args).output().is_ok_and(|o| o.status.success());
        fs::create_dir_all(base.join("outer")).unwrap();
        if !git(&base.join("outer"), &["init", "-q"]) {
            return;
        }
        put(&base, "elsewhere/secret.txt", 0o644, "secret\n");
        put(&base, "outer/secret.txt", 0o644, "secret\n");
        for (name, worktree) in [("beside", base.join("elsewhere")), ("inner", base.join("outer"))] {
            let r = base.join("outer").join(name);
            fs::create_dir_all(r.join(".git/objects")).unwrap();
            fs::create_dir_all(r.join(".git/refs")).unwrap();
            put(&r, ".git/HEAD", 0o644, "ref: refs/heads/main\n");
            put(&r, ".git/config", 0o644, &format!("[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tworktree = {}\n", worktree.display()));
            put(&r, "recipe.toml", 0o644, "setup = \"setup.sh\"\nprofile = \"deps-apt\"\ninclude = [\"secret.txt\"]\n");
            put(&r, "setup.sh", 0o755, SETUP);
            let lines = include_lines(&r, None);
            assert_eq!(lines.len(), 1, "{name}: {lines:?}");
            assert!(lines[0].contains("not in a git checkout of its own"), "{name}: {lines:?}");
        }
        // A real checkout, and a worktree of it (its `.git` a file), are their own.
        assert!(checkout_top(&base.join("outer")).is_ok());
        if git(&base.join("outer"), &["-c", "user.email=a@example.com", "-c", "user.name=a", "commit", "-q", "--allow-empty", "-m", "x"]) && git(&base.join("outer"), &["worktree", "add", "-q", base.join("wt").to_str().unwrap()]) {
            assert_eq!(fs::canonicalize(checkout_top(&base.join("wt")).unwrap()).unwrap(), fs::canonicalize(base.join("wt")).unwrap());
        }
    }

    /// `git` in `dir`, quietly; whether it succeeded.
    fn git_ok(dir: &Path, args: &[&str]) -> bool {
        std::process::Command::new("git").arg("-C").arg(dir).args(args).output().is_ok_and(|o| o.status.success())
    }

    /// The top is the nearest directory with a `.git` (item 10): a nested checkout is its own
    /// top, a `.git` file marks one as a directory does, and git's answer never moves it.
    #[test]
    fn the_top_is_the_nearest_directory_with_a_dot_git() {
        let base = scratch().join("nearest");
        fs::create_dir_all(base.join("outer/inner/sub")).unwrap();
        if checkout_top(&base).is_ok() || !git_ok(&base.join("outer"), &["init", "-q"]) {
            return; // TMPDIR is inside a checkout here, or there is no git
        }
        let canon = |p: &Path| fs::canonicalize(p).unwrap();
        assert_eq!(checkout_top(&base.join("outer/inner/sub")).unwrap(), canon(&base.join("outer")));
        // A nested checkout is the top of what is under it.
        assert!(git_ok(&base.join("outer/inner"), &["init", "-q"]));
        assert_eq!(checkout_top(&base.join("outer/inner/sub")).unwrap(), canon(&base.join("outer/inner")));
        // A `.git` file (a separate git directory) marks the top.
        fs::create_dir_all(base.join("gf/sub")).unwrap();
        assert!(git_ok(&base, &["init", "-q", "--separate-git-dir", base.join("sep").to_str().unwrap(), base.join("gf").to_str().unwrap()]));
        assert!(fs::symlink_metadata(base.join("gf/.git")).unwrap().is_file());
        assert_eq!(checkout_top(&base.join("gf/sub")).unwrap(), canon(&base.join("gf")));
        // A `.git` file in `inner` naming the enclosing repository, whose `core.worktree` names
        // the enclosing directory: git would take `outer` for the top; that is refused, and
        // nothing of `outer` is read.
        let enc = base.join("enclosing");
        fs::create_dir_all(enc.join("inner")).unwrap();
        assert!(git_ok(&enc, &["init", "-q"]));
        assert!(git_ok(&enc, &["config", "core.worktree", canon(&enc).to_str().unwrap()]));
        put(&enc, "secret.txt", 0o644, "outer\n");
        put(&enc, "inner/.git", 0o644, &format!("gitdir: {}\n", canon(&enc.join(".git")).display()));
        put(&enc, "inner/recipe.toml", 0o644, "setup = \"setup.sh\"\nprofile = \"deps-apt\"\ninclude = [\"secret.txt\"]\n");
        put(&enc, "inner/setup.sh", 0o755, SETUP);
        let why = checkout_top(&enc.join("inner")).unwrap_err();
        assert!(why.contains("is not in a git checkout of its own: the nearest directory with a .git is"), "{why}");
        let lines = include_lines(&enc.join("inner"), None);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("not in a git checkout of its own"), "{lines:?}");
        // Git's whole answer is compared, not its first line: a `core.worktree` of the top, a
        // line feed and more names another directory, and is refused.
        let nl = base.join("nl");
        fs::create_dir_all(&nl).unwrap();
        assert!(git_ok(&nl, &["init", "-q"]));
        let other = format!("{}\nx", canon(&nl).display());
        fs::create_dir_all(&other).unwrap();
        assert!(git_ok(&nl, &["config", "core.worktree", &other]));
        let why = checkout_top(&nl).unwrap_err();
        assert!(why.contains("is not in a git checkout of its own"), "{why}");
        // A bare repository is no checkout: neither as itself nor as a directory's `.git`.
        assert!(git_ok(&base, &["init", "-q", "--bare", base.join("bare.git").to_str().unwrap()]));
        assert_eq!(checkout_top(&base.join("bare.git")).unwrap_err(), format!("{} is not in a git checkout", base.join("bare.git").display()));
        fs::create_dir_all(base.join("x")).unwrap();
        assert!(git_ok(&base, &["init", "-q", "--bare", base.join("x/.git").to_str().unwrap()]));
        assert!(checkout_top(&base.join("x")).unwrap_err().contains("is not in a git checkout of its own"));
    }

    /// The marker is found by name, with search permission alone (item 12): a directory that may
    /// be passed through but not listed is examined all the same. `.GIT` on a case-sensitive file
    /// system is, by decision, no marker (git agrees), so the top is the enclosing checkout; a
    /// `.git` in such a directory makes it the top; a directory that cannot be searched is refused.
    #[test]
    fn an_unlistable_directory_is_examined_by_name_and_dot_git_in_another_case_is_no_marker() {
        let base = scratch().join("by-name");
        fs::create_dir_all(base.join("outer/mid/sub")).unwrap();
        fs::create_dir_all(base.join("outer/mid/.GIT")).unwrap();
        fs::create_dir_all(base.join("outer/lid/sub")).unwrap();
        fs::create_dir_all(base.join("outer/shut/sub")).unwrap();
        if checkout_top(&base).is_ok() || !git_ok(&base.join("outer"), &["init", "-q"]) || !git_ok(&base.join("outer/lid"), &["init", "-q"]) || running_as_root() {
            return; // TMPDIR is inside a checkout, there is no git, or root reads any directory
        }
        let canon = |p: &Path| fs::canonicalize(p).unwrap();
        let (outer, lid) = (canon(&base.join("outer")), canon(&base.join("outer/lid")));
        let case_insensitive = fs::symlink_metadata(base.join("outer/mid/.git")).is_ok();
        let mode = |rel: &str, m: u32| fs::set_permissions(base.join(rel), fs::Permissions::from_mode(m)).unwrap();
        mode("outer/mid", 0o311);
        mode("outer/lid", 0o311);
        mode("outer/shut", 0o000);
        let cased = checkout_top(&base.join("outer/mid/sub"));
        let marked = checkout_top(&base.join("outer/lid/sub"));
        let shut_itself = checkout_top(&base.join("outer/shut"));
        let shut_on_the_way = checkout_top(&base.join("outer/shut/sub"));
        for rel in ["outer/mid", "outer/lid", "outer/shut"] {
            mode(rel, 0o755);
        }
        if !case_insensitive {
            assert_eq!(cased.unwrap(), outer, "mid, unlistable, holds .GIT: no marker on this file system");
        }
        assert_eq!(marked.unwrap(), lid, "lid, unlistable, holds .git: the top");
        let why = shut_itself.unwrap_err();
        assert!(why.contains("not in a git checkout of its own") && why.contains("could not be examined"), "{why}");
        assert!(shut_on_the_way.is_err(), "{shut_on_the_way:?}");
    }

    /// A `.git`, a directory or a file, in any ASCII case, is never entered, read or sent: not by
    /// the recipe directory's walk, and not by `include`.
    #[test]
    fn a_dot_git_in_any_case_and_of_any_kind_is_never_sent() {
        let top = scratch().join("cased");
        put(&top, "recipe.toml", 0o644, "setup = \"setup.sh\"\nprofile = \"deps-apt\"\n");
        put(&top, "setup.sh", 0o755, SETUP);
        put(&top, ".GIT/config", 0o644, "[remote \"origin\"]\n");
        put(&top, "sub/.Git/config", 0o644, "x");
        put(&top, "file/.git", 0o644, "gitdir: /elsewhere\n");
        put(&top, "file/kept", 0o644, "x");
        let (_, packed) = read_from(&top, None).unwrap();
        let paths: Vec<String> = packed.entries.iter().map(|e| String::from_utf8_lossy(&e.path).into_owned()).collect();
        assert!(!paths.iter().any(|p| p.split('/').any(|c| c.eq_ignore_ascii_case(".git"))), "{paths:?}");
        assert!(paths.contains(&"file/kept".to_string()), "{paths:?}");
        // By `include`, from a source holding the same: no pattern reaches them.
        let s = source_dir();
        put(&s, ".GIT/config", 0o644, "x");
        // Where case is ignored (a Mac's usual disk) that is a `.git`, and the source a broken checkout,
        // refused whole. The names below it are still tried.
        if cfg!(target_os = "macos") && fs::symlink_metadata(s.join(".git")).is_ok() {
            fs::remove_dir_all(s.join(".GIT")).unwrap();
        }
        put(&s, "crates/a/.Git/HEAD", 0o644, "x");
        put(&s, "crates/b/.git", 0o644, "gitdir: /elsewhere\n");
        for pattern in [".GIT/config", "crates/a/.Git/HEAD", "crates/b/.git", "**/HEAD", "**/config"] {
            let r = include_recipe(&format!("[\"{pattern}\"]"));
            let lines = include_lines(&r, Some(&s));
            assert_eq!(lines.len(), 1, "{pattern}: {lines:?}");
            assert!(lines[0].contains("matches no file"), "{pattern}: {lines:?}");
        }
    }

    /// A directory on the way that may be passed through but not listed (mode 0711) is no
    /// obstacle: only the recipe directory itself is listed.
    #[test]
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn a_directory_on_the_way_needs_only_search_permission() {
        use std::os::unix::fs::PermissionsExt;
        let base = scratch().join("search-only");
        put(&base, "mid/env/recipe.toml", 0o644, "setup = \"setup.sh\"\nprofile = \"deps-apt\"\n");
        put(&base, "mid/env/setup.sh", 0o755, SETUP);
        fs::set_permissions(base.join("mid"), fs::Permissions::from_mode(0o311)).unwrap();
        let r = read_from(&base.join("mid/env"), None);
        fs::set_permissions(base.join("mid"), fs::Permissions::from_mode(0o755)).unwrap();
        if running_as_root() {
            return;
        }
        assert!(r.is_ok(), "{r:?}");
    }

    /// Root reads any directory, so the permission test says nothing as root.
    fn running_as_root() -> bool {
        std::process::Command::new("id").arg("-u").output().is_ok_and(|o| o.stdout.starts_with(b"0\n"))
    }

    #[test]
    fn double_star_matches_any_number_of_directories_and_none() {
        let s = source_dir();
        put(&s, "crates/a/deep/er/Cargo.toml", 0o644, "x\n");
        let r = include_recipe("[\"crates/**/Cargo.toml\"]");
        let (_, packed) = read_from(&r, Some(&s)).unwrap();
        assert_eq!(packed.included, ["deps/crates/a/Cargo.toml", "deps/crates/a/deep/er/Cargo.toml", "deps/crates/b/Cargo.toml"]);
        // `**` first matches the top too; a file found by two patterns is taken once.
        let r = include_recipe("[\"**/Cargo.toml\", \"Cargo.toml\"]");
        let (_, packed) = read_from(&r, Some(&s)).unwrap();
        assert_eq!(packed.included.len(), 4, "{:?}", packed.included);
        assert_eq!(packed.included[0], "deps/Cargo.toml");
    }

    /// recipe.toml is read twice, once to see its `include`: one that changed in between is refused.
    #[test]
    fn a_recipe_toml_that_changes_between_its_two_reads_is_refused() {
        let (r, s) = (include_recipe("[\"Cargo.toml\"]"), source_dir());
        let flag = Arc::new(AtomicBool::new(false));
        let seen = flag.clone();
        let toml = r.join("recipe.toml");
        let got = read_listing_from(
            &r,
            "x",
            Some(Source::Given(&s)),
            &|path| {
                if path.ends_with("recipe.toml") {
                    fs::write(path, "setup = \"setup.sh\"\nprofile = \"deps-apt\"\n").unwrap();
                }
            },
            &move |fd| list(fd, &seen),
            &flag,
        );
        assert_eq!(got.map(|_| ()).unwrap_err(), ["recipe.toml: changed while it was read; build again"], "{}", toml.display());
    }

    #[test]
    fn name_and_include_are_keys_of_a_recipe() {
        let ok = |t: &str| parse(&format!("setup = \"setup.sh\"\nprofile = \"p\"\n{t}"), "rust-web", &[f("setup.sh", 0o755, "")], &[]);
        let r = ok("name = \"hostside\"\ninclude = [\"Cargo.toml\", \"crates/*/Cargo.toml\"]\n").unwrap();
        assert_eq!((r.name.as_deref(), r.include.as_slice()), (Some("hostside"), ["Cargo.toml".to_string(), "crates/*/Cargo.toml".to_string()].as_slice()));
        assert!(ok("").map(|r| r.name.is_none() && r.include.is_empty()).unwrap());
        let name_rule = "recipe.toml: name: not an environment's name (1 to 40 of a-z, 0-9 and -, starting with a letter or a digit)";
        for bad in ["Hostside", "-x", "", "a_b", &"a".repeat(41)] {
            assert_eq!(ok(&format!("name = {bad:?}\n")).unwrap_err(), [name_rule], "{bad}");
        }
        assert!(ok(&format!("name = {:?}\n", "a".repeat(40))).is_ok());
        assert_eq!(ok("name = 3\n").unwrap_err(), ["recipe.toml: name: a string, an environment's name, such as \"rust-web\""]);
        assert!(ok("include = []\n").unwrap_err()[0].starts_with("recipe.toml: include: must be an array of one or more path patterns"));
        assert_eq!(ok("include = [\"/etc\"]\n").unwrap_err(), ["recipe.toml: include: \"/etc\" starts with /: a pattern is relative to the source directory"]);
    }

    /// `up` reads the name before it builds: the recipe's `name`, nothing, or a line saying why not.
    #[test]
    fn a_declared_name_is_read_on_its_own() {
        let top = scratch().join("named");
        let r = top.join(".hostside/env");
        put(&r, "recipe.toml", 0o644, "setup = \"setup.sh\"\n");
        let name = |top: &Path| checkout_recipe(top).map(|f| f.name);
        assert_eq!(name(&top).unwrap(), None);
        put(&r, "recipe.toml", 0o644, "name = \"hostside\"\nsetup = \"setup.sh\"\n");
        assert_eq!(name(&top).unwrap(), Some("hostside".into()));
        put(&r, "recipe.toml", 0o644, "name = \"Host\"\n");
        assert_eq!(name(&top).unwrap_err(), NoRecipe::Line("recipe.toml: name: not an environment's name (1 to 40 of a-z, 0-9 and -, starting with a letter or a digit)".into()));
        put(&r, "recipe.toml", 0o644, "name = 1\n");
        assert!(matches!(name(&top), Err(NoRecipe::Line(l)) if l.starts_with("recipe.toml: name: a string")));
        put(&r, "recipe.toml", 0o644, "name = \n");
        assert!(matches!(name(&top), Err(NoRecipe::Line(l)) if l.starts_with("recipe.toml: line 1, column ")));
        // Never through a symlink, as the walk reads it: a file elsewhere is not read.
        let elsewhere = r.join("elsewhere.toml");
        fs::write(&elsewhere, "name = \"other\"\n").unwrap();
        fs::remove_file(r.join("recipe.toml")).unwrap();
        symlink(&elsewhere, r.join("recipe.toml")).unwrap();
        assert_eq!(name(&top).unwrap_err(), NoRecipe::Line(format!("{} is a symlink; hostside up reads the recipe directory of the checkout itself, not through a symlink", r.join("recipe.toml").display())));
        fs::remove_file(r.join("recipe.toml")).unwrap();
        assert_eq!(name(&top).unwrap_err(), NoRecipe::Missing);
        // A FIFO is not a recipe.toml, and is not opened to block on.
        assert!(std::process::Command::new("mkfifo").arg(r.join("recipe.toml")).status().unwrap().success());
        assert_eq!(name(&top).unwrap_err(), NoRecipe::Missing);
    }

    /// `up` looks at `.hostside/capabilities.toml` as itself: there or not, and a link refused
    /// like the recipe directory's own (item 10).
    #[test]
    fn a_linked_capabilities_file_is_refused() {
        let top = scratch().join("caps");
        put(&top, ".hostside/env/recipe.toml", 0o644, "name = \"dev\"\n");
        assert!(!checkout_recipe(&top).unwrap().capabilities_file);
        put(&top, ".hostside/capabilities.toml", 0o644, "x = 1\n");
        assert!(checkout_recipe(&top).unwrap().capabilities_file);
        fs::remove_file(top.join(".hostside/capabilities.toml")).unwrap();
        let elsewhere = scratch().join("elsewhere.toml");
        fs::write(&elsewhere, "x = 1\n").unwrap();
        symlink(&elsewhere, top.join(".hostside/capabilities.toml")).unwrap();
        assert_eq!(
            checkout_recipe(&top).unwrap_err(),
            NoRecipe::Line(format!("{} is a symlink; hostside up reads the recipe directory of the checkout itself, not through a symlink", top.join(".hostside/capabilities.toml").display()))
        );
        // A dangling one too: it is not followed to see.
        fs::remove_file(&elsewhere).unwrap();
        assert!(matches!(checkout_recipe(&top), Err(NoRecipe::Line(l)) if l.contains("capabilities.toml is a symlink")));
    }

    /// A recipe directory inside the source is never matched: its files are entries already.
    #[test]
    fn include_never_matches_under_the_recipes_own_directory() {
        let s = source_dir();
        let r = s.join("env");
        fs::create_dir(&r).unwrap();
        put(&r, "recipe.toml", 0o644, "setup = \"setup.sh\"\nprofile = \"deps-apt\"\ninclude = [\"**/Cargo.toml\"]\n");
        put(&r, "setup.sh", 0o755, SETUP);
        put(&r, "Cargo.toml", 0o644, "mine\n");
        put(&r, "sub/Cargo.toml", 0o644, "mine\n");
        let (_, packed) = read_from(&r, Some(&s)).unwrap();
        assert_eq!(packed.included, ["deps/Cargo.toml", "deps/crates/a/Cargo.toml", "deps/crates/b/Cargo.toml"]);
    }

    /// Included entries have git's modes: directories 0755, files 0644 or 0755 by the owner's
    /// execute bit, whatever the source has, so the digest is the same from any checkout.
    #[test]
    fn included_entries_have_gits_modes_whatever_the_sources() {
        let r = include_recipe("[\"tool.sh\", \"d/f\", \"d/g\"]");
        let make = |dir_mode: u32, plain: u32, exec: u32| {
            let s = scratch().join("src");
            fs::create_dir(&s).unwrap();
            put(&s, "tool.sh", exec, "#!/bin/sh\n");
            put(&s, "d/f", plain, "f\n");
            put(&s, "d/g", exec, "g\n");
            mkdir(&s, "d", dir_mode);
            s
        };
        let a = read_from(&r, Some(&make(0o755, 0o644, 0o755))).unwrap().1;
        let b = read_from(&r, Some(&make(0o750, 0o600, 0o700))).unwrap().1;
        assert_eq!(hex(&a.digest), hex(&b.digest));
        let toml = "setup = \"setup.sh\"\nprofile = \"deps-apt\"\ninclude = [\"tool.sh\", \"d/f\", \"d/g\"]\n".to_string();
        let mut by_hand = vec![
            f("recipe.toml", 0o644, &toml),
            f("setup.sh", 0o755, SETUP),
            d("deps", 0o755),
            d("deps/d", 0o755),
            f("deps/d/f", 0o644, "f\n"),
            f("deps/d/g", 0o755, "g\n"),
            f("deps/tool.sh", 0o755, "#!/bin/sh\n"),
        ];
        by_hand.sort_by(|x, y| x.path.cmp(&y.path));
        assert_eq!(hex(&a.digest), hx(&by_hand));
    }

    /// The source may be reached through a link; it is resolved once, and nothing inside it is followed.
    #[test]
    fn a_source_reached_through_a_link_works_and_links_inside_it_are_not_followed() {
        let (r, s) = (include_recipe("[\"Cargo.toml\", \"crates/*/Cargo.toml\"]"), source_dir());
        let link = scratch().join("checkout");
        symlink(&s, &link).unwrap();
        let (_, via) = read_from(&r, Some(&link)).unwrap();
        let (_, direct) = read_from(&r, Some(&s)).unwrap();
        assert_eq!(hex(&via.digest), hex(&direct.digest));
        assert_eq!(via.included, direct.included);
        // A link inside, to a directory that holds a match, is not walked.
        let other = scratch().join("other");
        put(&other, "x/Cargo.toml", 0o644, "x");
        symlink(&other, s.join("crates/lnk")).unwrap();
        let (_, again) = read_from(&r, Some(&link)).unwrap();
        assert_eq!(again.included, direct.included);
        // And the recipe directory inside a linked source is still left out.
        let inner = s.join("env");
        fs::create_dir(&inner).unwrap();
        put(&inner, "recipe.toml", 0o644, "setup = \"setup.sh\"\nprofile = \"deps-apt\"\ninclude = [\"**/Cargo.toml\"]\n");
        put(&inner, "setup.sh", 0o755, SETUP);
        put(&inner, "Cargo.toml", 0o644, "mine");
        let (_, packed) = read_from(&inner, Some(&link)).unwrap();
        assert!(packed.included.iter().all(|f| !f.starts_with("deps/env/")), "{:?}", packed.included);
    }

    /// When the recipe directory is the source, everything is under it: every pattern matches nothing.
    #[test]
    fn a_recipe_directory_that_is_the_source_matches_nothing() {
        let r = include_recipe("[\"Cargo.toml\", \"**/setup.sh\"]");
        put(&r, "Cargo.toml", 0o644, "mine");
        let lines = include_lines(&r, Some(&r));
        assert_eq!(lines, ["recipe.toml: include: \"Cargo.toml\" matches no file in R", "recipe.toml: include: \"**/setup.sh\" matches no file in R"]);
        // A recipe with no include: an implicit source says nothing, a given one is refused.
        let plain = scratch().join("v1");
        fs::create_dir(&plain).unwrap();
        v1(&plain, 0o644, 0o755, "../setup.sh");
        let s = source_dir();
        let implicit = read_listing_from(&plain, "x", Some(Source::Implicit(&s)), &|_| {}, &|fd| list(fd, &AtomicBool::new(false)), &Arc::new(AtomicBool::new(false)));
        assert_eq!(hex(&implicit.unwrap().1.digest), "369b72807037306b763f101e6e0ce70bc46cb04491998ee95ab0fabf559a2899");
        assert!(read_from(&plain, Some(&s)).is_err());
    }

    /// The recipe directory is recognised by what it is (device and inode), not by how the
    /// source's path is spelled: the source reached through a link still holds it. (The recipe
    /// directory itself is never reached through a link.)
    #[test]
    fn the_recipe_directory_is_known_by_identity_not_by_its_path() {
        let s = source_dir();
        let inner = s.join("env");
        fs::create_dir(&inner).unwrap();
        put(&inner, "recipe.toml", 0o644, "setup = \"setup.sh\"\nprofile = \"deps-apt\"\ninclude = [\"**/Cargo.toml\"]\n");
        put(&inner, "setup.sh", 0o755, SETUP);
        put(&inner, "Cargo.toml", 0o644, "mine");
        let via = scratch().join("source-link");
        symlink(&s, &via).unwrap();
        let (_, packed) = read_from(&inner, Some(&via)).unwrap();
        assert_eq!(packed.included, ["deps/Cargo.toml", "deps/crates/a/Cargo.toml", "deps/crates/b/Cargo.toml"]);
        // And the source itself reached through a link, with the recipe directory the source: nothing.
        let link = scratch().join("src-link");
        symlink(&inner, &link).unwrap();
        let lines = include_lines(&inner, Some(&link));
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].starts_with("recipe.toml: include: "), "the source is taken and the recipe directory is not read from it: {lines:?}");
        let recipe_link = scratch().join("recipe-link");
        symlink(&inner, &recipe_link).unwrap();
        assert!(read_from(&recipe_link, Some(&s)).unwrap_err()[0].contains("recipe-link is a symbolic link"));
    }

    /// `[sandbox] keep`: absent is no default, `false` is the default of not keeping.
    #[test]
    fn keep_false_is_a_default_and_absent_is_none() {
        let body = |sandbox: &str| put_body(&recipe(&format!("setup = \"setup.sh\"\nprofile = \"p\"\n{sandbox}")), "b", "d");
        assert_eq!(body("")["sandbox"], json!({}));
        assert_eq!(body("[sandbox]\nmem = \"1G\"\n")["sandbox"].get("persistent"), None);
        assert_eq!(body("[sandbox]\nkeep = false\n")["sandbox"], json!({"persistent": false}));
        assert_eq!(body("[sandbox]\nkeep = true\n")["sandbox"], json!({"persistent": true}));
        assert_eq!(body("[sandbox]\nkeep = \"1h\"\n")["sandbox"], json!({"persistent": true, "snapshot_expiry_ms": 3_600_000}));
    }
}
