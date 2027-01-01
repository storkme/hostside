//! `include` (docs/recipes.md): files of the source directory that a build needs and that live
//! outside the recipe directory. Each becomes an entry of the build directory at
//! `deps/<its path from the source>`, as if a person had copied it there before the build, so
//! the digest and the upload are those of that directory.
//!
//! The source directory is walked by descriptors, as the recipe directory is: never into a
//! directory named `.git`, never through a symlink, and only as far as the patterns ask.

use super::*;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Where `include` reads from. `Given` is a `--source` a person wrote: a recipe with no `include`
/// refuses it. `Implicit` is the checkout's top that `up` uses, and a recipe with no `include`
/// has nothing to read from it and says nothing.
#[derive(Debug, Clone, Copy)]
pub enum Source<'a> {
    Given(&'a Path),
    Implicit(&'a Path),
}

/// One part of a pattern: `**` (any number of directories), or a name in which `*` is any run
/// of bytes within it.
#[derive(Debug, Clone, PartialEq)]
enum Part {
    Deep,
    Glob(Vec<u8>),
}

/// The directory the included files go under in the build directory.
const DEPS: &[u8] = b"deps";

/// One pattern, checked: the reason (without the key's prefix) when it is not one.
fn parts(pattern: &str) -> Result<Vec<Part>, String> {
    let shown = crate::display::quoted(pattern);
    if pattern.is_empty() {
        return Err(format!("{shown} is empty"));
    }
    if pattern.starts_with('/') {
        return Err(format!("{shown} starts with /: a pattern is relative to the source directory"));
    }
    let mut out = Vec::new();
    for part in pattern.split('/') {
        match part {
            "" => return Err(format!("{shown} has an empty part (a // or a / at the end)")),
            ".." => return Err(format!("{shown} has a .. part: a pattern stays inside the source directory")),
            "." => return Err(format!("{shown} has a . part: leave it out")),
            "**" => out.push(Part::Deep),
            p => out.push(Part::Glob(p.as_bytes().to_vec())),
        }
    }
    if out.last() == Some(&Part::Deep) {
        return Err(format!("{shown} ends in **: end a pattern with the name of the files"));
    }
    Ok(out)
}

/// `include`'s value: an array of one or more patterns, each checked; the reason when it is not.
pub(super) fn patterns(v: &toml::Value) -> Result<Vec<String>, String> {
    let not_a_list = "must be an array of one or more path patterns, such as [\"Cargo.toml\", \"crates/*/Cargo.toml\"]";
    let items = v.as_array().ok_or(not_a_list)?;
    let list = items.iter().map(|x| x.as_str().map(String::from)).collect::<Option<Vec<_>>>().ok_or(not_a_list)?;
    if list.is_empty() {
        return Err(not_a_list.into());
    }
    for p in &list {
        parts(p)?;
    }
    Ok(list)
}

/// What a first look at `recipe.toml` found.
#[derive(Default)]
pub(super) struct Peek {
    /// The file was read and is TOML.
    pub ok: bool,
    /// It has an `include` key, valid or not.
    pub has_key: bool,
    /// The patterns, when the key is valid.
    pub patterns: Vec<String>,
}

/// A first look at `recipe.toml` for its `include`, before the directory is hashed: the walk is
/// sorted by path, and the included files take their places in it. The file that is hashed is
/// read again; a recipe.toml that changed between the two reads is refused there.
pub(super) fn peek(root: &fs::File) -> Peek {
    let Ok(fd) = open_rel(root.as_raw_fd(), b"recipe.toml", libc::O_RDONLY | libc::O_NONBLOCK) else {
        return Peek::default();
    };
    let Ok(st) = fstat(fd.as_raw_fd()) else {
        return Peek::default();
    };
    if st.st_mode & libc::S_IFMT != libc::S_IFREG || st.st_size.max(0) as u64 > TOML_MAX as u64 {
        return Peek::default();
    }
    let mut text = String::new();
    if fs::File::from(fd).take(TOML_MAX as u64).read_to_string(&mut text).is_err() {
        return Peek::default();
    }
    let Ok(table) = text.parse::<toml::Table>() else {
        return Peek::default();
    };
    match table.get("include") {
        None => Peek { ok: true, ..Peek::default() },
        Some(v) => Peek { ok: true, has_key: true, patterns: patterns(v).unwrap_or_default() },
    }
}

/// The top of the git checkout that holds `dir`, or why not (items 10, 12): the nearest
/// directory, from `dir`'s real path upward, in which the file system resolves the name `.git`
/// (one `fstatat` without following a link, from a search-only descriptor: any kind of file is
/// a marker; no such name, go up; any other error, refused). No listing and no case folding: a
/// file system that ignores case finds `.GIT` by itself, as git's lookup does, and on one that
/// does not, `.GIT` is no repository to git or to us. Content inside a checkout can only add a
/// nearer marker, which makes the top smaller, never larger. Git is asked too, with every `GIT_*` variable
/// of the caller's removed, and its top of the work tree must be that same directory; when it
/// says anything else (a `.git` file naming an enclosing repository, `core.worktree`, a bare
/// repository) it is refused: git's answer never moves the top. Every path in the text is
/// escaped as `escaped_path` escapes it, so the line it joins is printed as it comes.
pub fn checkout_top(dir: &Path) -> Result<std::path::PathBuf, String> {
    let shown = escaped_path(dir);
    let real = fs::canonicalize(dir).map_err(|e| format!("{shown}: {e}"))?;
    let top = nearest_marker(&real, &shown)?.ok_or_else(|| format!("{shown} is not in a git checkout"))?;
    let mut git = std::process::Command::new("git");
    git.arg("-C").arg(&real).args(["rev-parse", "--show-toplevel"]).stdin(std::process::Stdio::null());
    // Its messages untranslated: one of them is looked for.
    git.env("LC_ALL", "C");
    for (k, _) in std::env::vars_os() {
        if k.as_bytes().starts_with(b"GIT_") {
            git.env_remove(&k);
        }
    }
    let out = git.output().map_err(|e| format!("git could not be run to find the checkout of {shown}: {e}"))?;
    // Git's whole answer is the path, less exactly one final line feed: a path may hold a line
    // feed, and its first line alone is another path. An empty answer is none.
    let answer = out.stdout.strip_suffix(b"\n").unwrap_or(&out.stdout);
    let said = (!answer.is_empty()).then(|| std::path::PathBuf::from(OsStr::from_bytes(answer)));
    // Git's refusal of another user's repository is said as what it is, in git's words.
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if let Some(why) = stderr.lines().find(|l| l.contains("detected dubious ownership")) {
            return Err(format!(
                "{shown} is in a git checkout that belongs, in whole or in part, to another user, and git will not read it (git: {}); run hostside as the user who owns {top}, its .git and the git directory it uses, or in a copy of your own with its git directory inside it; if you trust whoever owns those, you can instead name the directory in git's safe.directory setting",
                crate::display::escape_display(why.strip_prefix("fatal: ").unwrap_or(why)),
                top = escaped_path(&top),
            ));
        }
    }
    match said.filter(|_| out.status.success()).and_then(|t| fs::canonicalize(t).ok()) {
        Some(t) if t == top => Ok(top),
        _ => Err(format!(
            "{shown} is not in a git checkout of its own: the nearest directory with a .git is {}, and git does not take it for the top of its work tree (a .git file naming another repository, core.worktree, or a bare repository)",
            escaped_path(&top)
        )),
    }
}

/// The nearest directory of `real` (a canonical path), itself first, in which the name `.git`
/// resolves: each directory opened from `/` with search permission alone, each probed by name.
/// `None` when none has it; the line when a directory on the way cannot be opened or probed.
fn nearest_marker(real: &Path, shown: &str) -> Result<Option<std::path::PathBuf>, String> {
    let mut levels = vec![(std::path::PathBuf::from("/"), open_at(libc::AT_FDCWD, b"/", SEARCH | libc::O_DIRECTORY).map_err(|e| format!("{shown}: /: {e}"))?)];
    for part in real.components().skip(1) {
        let (path, fd) = levels.last().expect("the root is first");
        let path = path.join(part);
        let next = open_at(fd.as_raw_fd(), part.as_os_str().as_bytes(), SEARCH | libc::O_DIRECTORY).map_err(|e| format!("{shown} is not in a git checkout of its own: {} could not be examined ({e})", escaped_path(&path)))?;
        levels.push((path, next));
    }
    for (path, fd) in levels.iter().rev() {
        match lstat_at(fd.as_raw_fd(), b".git") {
            Ok(_) => return Ok(Some(path.clone())),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
            Err(e) => return Err(format!("{shown} is not in a git checkout of its own: {} could not be examined ({e})", escaped_path(path))),
        }
    }
    Ok(None)
}

/// A name that is `.git` without regard to ASCII case: never entered, read or sent by a walk.
pub(super) fn is_dot_git(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b".git")
}

/// The files `include` took, ready to join the walk's entries.
pub(super) struct Found {
    /// Entries at `deps/…`, each file with no content yet (it is read from `root` in its turn).
    pub entries: Vec<Entry>,
    /// The files, as `deps/<path>`, in the digest's order.
    pub files: Vec<String>,
    /// For each file's entry path, its path under `root`.
    pub src: HashMap<Vec<u8>, Vec<u8>>,
    pub root: fs::File,
    /// The source directory as it is shown in a line.
    pub shown: String,
}

/// The include step of a read: nothing when the recipe has no `include` and none was asked for;
/// the files when it has; lines (each a problem) when it cannot be done. `peek` is the first
/// look at recipe.toml, `nodes` the recipe directory's own entries.
#[allow(clippy::too_many_arguments)]
pub(super) fn phase(dir: &Path, recipe: &fs::File, shown: &str, source: Option<Source<'_>>, peek: &Peek, nodes: &[Entry], lister: &Lister, cancel: &Arc<AtomicBool>) -> Result<Option<Found>, Vec<String>> {
    if peek.patterns.is_empty() {
        return match source {
            Some(Source::Given(s)) if peek.ok && !peek.has_key => Err(vec![format!("--source {}: recipe.toml has no include, so no file is read from there", escaped_path(s))]),
            _ => Ok(None),
        };
    }
    if nodes.iter().any(|n| n.path == DEPS) {
        return Err(vec![format!("{}: the recipe directory has its own deps; with include, deps/ is where the included files go", display(shown, Path::new("deps")))]);
    }
    let src = match source {
        Some(Source::Given(s) | Source::Implicit(s)) => s.to_path_buf(),
        None => checkout_top(dir).map_err(|why| vec![format!("recipe.toml: include: {why}; give --source DIR")])?,
    };
    let mut src_shown = escaped_path(&src);
    while src_shown.len() > 1 && src_shown.ends_with('/') {
        src_shown.pop();
    }
    // The source's own path is resolved once, here, to its real path: a checkout is often reached
    // through a link. Everything after works on the resolved path, and nothing inside it is followed.
    let real = match fs::canonicalize(&src) {
        Ok(r) if r.is_dir() => r,
        Ok(_) => return Err(vec![format!("{src_shown}: not a directory")]),
        Err(e) => return Err(vec![format!("{src_shown}: {e}")]),
    };
    // Opened once, from `/`, a component at a time and through no link (a link put on the way
    // since it was resolved is refused); this descriptor is the root of the walk and of every read.
    let root = open_physical(&real, &src_shown).map_err(|line| vec![line])?;
    let tracked = match nearest_marker(&real, &src_shown).map_err(|line| vec![line])? {
        None => None,
        Some(_) => {
            let top = checkout_top(&real).map_err(|line| vec![format!("recipe.toml: include: {line}")])?;
            let output = crate::git::local::git(&top).args(["ls-files", "-z"]).output()
                .map_err(|e| vec![format!("recipe.toml: include: git could not list tracked files: {}", crate::display::said(&e.to_string()))])?;
            if !output.status.success() {
                // Which it was: git's own exit, and the first line of its stderr, escaped and
                // bounded after the escaping (the printed line never grows past the bound,
                // whatever the escaping expanded to).
                use std::os::unix::process::ExitStatusExt;
                let status = match output.status.code() {
                    Some(c) => format!("exit status {c}"),
                    None => format!("killed by signal {}", output.status.signal().unwrap_or_default()),
                };
                let cause = ls_files_failed(&status, &output.stderr);
                return Err(vec![format!("recipe.toml: include: git could not list tracked files ({cause})")]);
            }
            let prefix = real.strip_prefix(&top).expect("checkout top contains source").as_os_str().as_bytes().to_vec();
            let paths: BTreeSet<Vec<u8>> = output.stdout.split(|b| *b == 0).filter(|p| !p.is_empty()).map(<[u8]>::to_vec).collect();
            Some((prefix, paths))
        }
    };
    let mut compiled = Vec::new();
    for p in &peek.patterns {
        compiled.push((p.clone(), parts(p).map_err(|why| vec![format!("recipe.toml: include: {why}")])?));
    }
    // The recipe's own directory: its files are entries of the build directory at their own
    // paths already, so no pattern takes anything under it. When it is the source itself, that
    // is everything, and every pattern matches no file. Judged by identity (device and inode) of
    // directories this process has opened, not by path text: the path only says where to look.
    let (mut skip, mut everything) = (None, false);
    #[allow(clippy::unnecessary_cast)] // the types differ by platform (macOS: i32 for the device)
    let ident = |fd: RawFd| fstat(fd).ok().map(|st| (st.st_dev as u64, st.st_ino as u64));
    if let (Ok(d), Some(root_id)) = (fs::canonicalize(dir), ident(root.as_raw_fd())) {
        if let Ok(r) = d.strip_prefix(&real) {
            let rel = r.as_os_str().as_bytes().to_vec();
            let opened = if rel.is_empty() {
                root.as_fd().try_clone_to_owned().ok()
            } else {
                open_rel(root.as_raw_fd(), &rel, libc::O_RDONLY | libc::O_DIRECTORY).ok()
            };
            let recipe_id = ident(recipe.as_raw_fd());
            if opened.as_ref().and_then(|o| ident(o.as_raw_fd())) == recipe_id && recipe_id.is_some() {
                if rel.is_empty() {
                    everything = recipe_id == Some(root_id);
                } else {
                    skip = Some(rel);
                }
            }
        }
    }
    let hits = if everything { Vec::new() } else { walk(&root, &src_shown, &compiled, skip.as_deref(), lister, cancel)? };
    // Each pattern must take a regular file, and only regular files.
    let mut files: BTreeMap<Vec<u8>, (u16, u64)> = BTreeMap::new();
    let mut problems = Vec::new();
    for (i, (text, _)) in compiled.iter().enumerate() {
        let mut mine = Vec::new();
        let mut refused = false;
        for h in hits.iter().filter(|h| h.pat == i) {
            // The index lists files: only a regular file is judged by it. A directory, a link or
            // any other kind of entry goes on to its own refusal below, tracked or not, as
            // before (a directory's name is never in the index, so it would read as untracked).
            let is_tracked = h.kind != libc::S_IFREG || tracked.as_ref().is_none_or(|(prefix, paths)| {
                let mut path = prefix.clone();
                if !path.is_empty() { path.push(b'/'); }
                path.extend_from_slice(&h.path);
                paths.contains(&path)
            });
            if is_tracked {
                mine.push(h);
            } else if !text.as_bytes().contains(&b'*') {
                let at = display(&src_shown, Path::new(OsStr::from_bytes(&h.path)));
                problems.push(format!("recipe.toml: include: {at} exists and git does not track it; a recipe reads only tracked files from a checkout (git add it, or copy it in yourself with hostside cp)"));
                refused = true;
            }
        }
        if mine.is_empty() && !refused {
            problems.push(format!("recipe.toml: include: {} matches no file in {src_shown}", crate::display::quoted(text)));
        }
        for h in mine {
            let at = display(&src_shown, Path::new(OsStr::from_bytes(&h.path)));
            match h.kind {
                libc::S_IFREG => {
                    // git's two modes: the digest does not depend on the machine's umask or the source's modes.
                    files.insert(h.path.clone(), (if h.mode & 0o100 != 0 { 0o755 } else { 0o644 }, h.mtime));
                }
                libc::S_IFDIR => problems.push(format!("recipe.toml: include: {} matches {at}, which is a directory, not a regular file", crate::display::quoted(text))),
                libc::S_IFLNK => problems.push(format!("recipe.toml: include: {} matches {at}, which is a symlink, not a regular file", crate::display::quoted(text))),
                _ => problems.push(format!("recipe.toml: include: {} matches {at}, which is not a regular file", crate::display::quoted(text))),
            }
        }
    }
    if !problems.is_empty() {
        return Err(problems);
    }
    // `deps` and each directory on the way to a file: all 0755, whatever the source's are.
    let now = crate::units::now_ms().max(0) as u64 / 1000;
    let mut made = BTreeSet::new();
    let mut entries = vec![Entry { kind: b'd', mode: 0o755, path: DEPS.to_vec(), content: Vec::new(), mtime: now }];
    let mut map = HashMap::new();
    let mut listed = Vec::new();
    for (path, (mode, mtime)) in &files {
        for (i, b) in path.iter().enumerate() {
            if *b == b'/' && made.insert(path[..i].to_vec()) {
                entries.push(Entry { kind: b'd', mode: 0o755, path: under(&path[..i]), content: Vec::new(), mtime: now });
            }
        }
        let at = under(path);
        entries.push(Entry { kind: b'f', mode: *mode, path: at.clone(), content: Vec::new(), mtime: *mtime });
        listed.push(String::from_utf8_lossy(&at).into_owned());
        map.insert(at, path.clone());
    }
    Ok(Some(Found { entries, files: listed, src: map, root, shown: src_shown }))
}

/// `deps/<path>`.
fn under(path: &[u8]) -> Vec<u8> {
    let mut p = DEPS.to_vec();
    p.push(b'/');
    p.extend_from_slice(path);
    p
}

/// A name met by a pattern's last part.
struct Hit {
    pat: usize,
    path: Vec<u8>,
    /// The file type bits, `S_IFREG` and the like.
    kind: libc::mode_t,
    mode: u16,
    mtime: u64,
}

/// A directory still to list: its path under the source, and the (pattern, part) pairs that are
/// looking for a match in it.
type Pending = (Vec<u8>, Vec<(usize, usize)>);

/// The names that a pattern's last part took, and the directories walked into (their modes).
type Walked = Vec<Hit>;

/// The cause after git's own exit: the first line of its stderr, escaped and bounded after the
/// escaping (the printed line never grows past the bound, whatever the escaping expanded to).
fn ls_files_failed(status: &str, stderr: &[u8]) -> String {
    let first = String::from_utf8_lossy(stderr);
    let first = crate::display::said(first.lines().next().unwrap_or_default());
    if first.is_empty() {
        status.to_string()
    } else {
        format!("{status}: {first}")
    }
}

/// Walks `root` as far as the patterns ask, all of them at once, one listing for each directory.
fn walk(root: &fs::File, shown: &str, pats: &[(String, Vec<Part>)], skip: Option<&[u8]>, lister: &Lister, cancel: &Arc<AtomicBool>) -> Result<Walked, Vec<String>> {
    let mut hits = Vec::new();
    let mut problems = Vec::new();
    let mut stack: Vec<Pending> = vec![(Vec::new(), (0..pats.len()).map(|p| (p, 0)).collect())];
    while let Some((rel, active)) = stack.pop() {
        if cancel.load(Ordering::Relaxed) {
            return Err(vec![]);
        }
        // `**` may match no directory: the part after it is also tried here.
        let mut act = active;
        let mut i = 0;
        while i < act.len() {
            let (p, k) = act[i];
            if pats[p].1[k] == Part::Deep && !act.contains(&(p, k + 1)) {
                act.push((p, k + 1));
            }
            i += 1;
        }
        let fd = if rel.is_empty() { root.as_fd().try_clone_to_owned() } else { open_rel(root.as_raw_fd(), &rel, libc::O_RDONLY | libc::O_DIRECTORY) };
        let listed = fd.and_then(|fd| lister(fd.as_raw_fd()).map(|names| (fd, names)));
        let (fd, names) = match listed {
            Ok(x) => x,
            Err(e) => {
                problems.push(format!("{}: {e}", display(shown, Path::new(OsStr::from_bytes(&rel)))));
                continue;
            }
        };
        for name in names {
            if is_dot_git(&name) {
                continue;
            }
            let mut path = rel.clone();
            if !path.is_empty() {
                path.push(b'/');
            }
            path.extend_from_slice(&name);
            if skip == Some(path.as_slice()) {
                continue;
            }
            let st = match lstat_at(fd.as_raw_fd(), &name) {
                Ok(st) => st,
                Err(e) => {
                    problems.push(format!("{}: {e}", display(shown, Path::new(OsStr::from_bytes(&path)))));
                    continue;
                }
            };
            let kind = st.st_mode & libc::S_IFMT;
            let (mode, mtime) = ((st.st_mode & 0o777) as u16, st.st_mtime.max(0) as u64);
            let mut child = Vec::new();
            for &(p, k) in &act {
                match &pats[p].1[k] {
                    Part::Deep => {
                        if kind == libc::S_IFDIR && name[0] != b'.' {
                            child.push((p, k));
                        }
                    }
                    Part::Glob(g) if (name[0] != b'.' || g.first() == Some(&b'.')) && glob(g, &name) => {
                        if k + 1 == pats[p].1.len() {
                            hits.push(Hit { pat: p, path: path.clone(), kind, mode, mtime });
                        } else if kind == libc::S_IFDIR {
                            child.push((p, k + 1));
                        }
                    }
                    Part::Glob(_) => {}
                }
            }
            if !child.is_empty() {
                child.sort();
                child.dedup();
                stack.push((path, child));
            }
        }
    }
    if problems.is_empty() {
        Ok(hits)
    } else {
        Err(problems)
    }
}

/// Whether `name` fits `pat`, in which `*` is any run of bytes (none included).
fn glob(pat: &[u8], name: &[u8]) -> bool {
    let (mut p, mut n) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while n < name.len() {
        if p < pat.len() && pat[p] == b'*' {
            star = Some(p);
            mark = n;
            p += 1;
        } else if p < pat.len() && pat[p] == name[n] {
            p += 1;
            n += 1;
        } else if let Some(s) = star {
            p = s + 1;
            mark += 1;
            n = mark;
        } else {
            return false;
        }
    }
    while p < pat.len() && pat[p] == b'*' {
        p += 1;
    }
    p == pat.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_fits_a_part_with_stars() {
        for (pat, name, want) in [
            ("Cargo.toml", "Cargo.toml", true),
            ("Cargo.toml", "Cargo.lock", false),
            ("*", "anything", true),
            ("*", ".hidden", true), // `glob` alone; the walk holds a leading dot apart
            ("*.toml", "a.toml", true),
            ("*.toml", "a.toml.bak", false),
            ("a*c", "abbbc", true),
            ("a*c", "ac", true),
            ("a*c", "abbb", false),
            ("a**c", "abc", true),
            ("*a*b*", "xaxbx", true),
            ("*a*b*", "xbxax", false),
            ("a?", "ab", false),
            ("a[b]", "ab", false),
        ] {
            assert_eq!(glob(pat.as_bytes(), name.as_bytes()), want, "{pat} against {name}");
        }
    }

    #[test]
    fn a_pattern_is_refused_with_its_reason() {
        for (pattern, said) in [
            ("", "\"\" is empty"),
            ("/etc/passwd", "starts with /"),
            ("../x/Cargo.toml", "has a .. part"),
            ("a/../b", "has a .. part"),
            ("./Cargo.toml", "has a . part"),
            ("a//b", "has an empty part"),
            ("a/", "has an empty part"),
            ("crates/**", "ends in **"),
            ("**", "ends in **"),
        ] {
            let why = parts(pattern).unwrap_err();
            assert!(why.contains(said), "{pattern:?}: {why}");
            assert!(why.starts_with(&format!("{pattern:?}")), "it names the pattern: {why}");
        }
        assert_eq!(parts("crates/*/Cargo.toml").unwrap(), vec![Part::Glob(b"crates".to_vec()), Part::Glob(b"*".to_vec()), Part::Glob(b"Cargo.toml".to_vec())]);
        assert_eq!(parts("**/Cargo.toml").unwrap(), vec![Part::Deep, Part::Glob(b"Cargo.toml".to_vec())]);
        // `**` inside a part is two stars.
        assert_eq!(parts("a**b").unwrap(), vec![Part::Glob(b"a**b".to_vec())]);
    }

    /// The cause a failed `git ls-files` leaves: git's first stderr line, escaped and bounded
    /// after the escaping — a control byte in git's output cannot forge a hint line, and the
    /// printed line is never longer than the bound, whatever the escaping grew to.
    #[test]
    fn a_failed_ls_files_is_escaped_and_bounded() {
        assert_eq!(
            ls_files_failed("exit status 2", b"fatal: bad\\path\x1b[0m\nmore"),
            "exit status 2: fatal: bad\\\\path\\x1B[0m"
        );
        assert_eq!(ls_files_failed("killed by signal 9", b""), "killed by signal 9");
        let long = format!("{}\nnext", "x".repeat(600));
        let cause = ls_files_failed("exit status 128", long.as_bytes());
        assert_eq!(cause.chars().count(), "exit status 128: ".chars().count() + 200);
    }

    #[test]
    fn the_value_is_a_list_of_one_or_more_patterns() {
        let v = |s: &str| format!("include = {s}").parse::<toml::Table>().unwrap().remove("include").unwrap();
        assert_eq!(patterns(&v("[\"Cargo.toml\"]")).unwrap(), ["Cargo.toml"]);
        for bad in ["[]", "\"Cargo.toml\"", "[1]", "[\"a\", 2]"] {
            assert!(patterns(&v(bad)).unwrap_err().starts_with("must be an array of one or more path patterns"), "{bad}");
        }
        assert!(patterns(&v("[\"ok\", \"/bad\"]")).unwrap_err().contains("starts with /"));
    }
}

#[cfg(test)]
mod dot_tests {
    use super::*;

    /// `*` and `**` do not take a name that starts with `.`; a part that starts with `.` does.
    #[test]
    fn a_leading_dot_is_matched_only_by_a_part_that_starts_with_one() {
        let s = scratch_src();
        let taken = |pattern: &str| -> Vec<String> {
            let pats = vec![(pattern.to_string(), parts(pattern).unwrap())];
            let root = fs::File::open(&s).unwrap();
            let flag = Arc::new(AtomicBool::new(false));
            let seen = flag.clone();
            let hits = walk(&root, "S", &pats, None, &move |fd| list(fd, &seen), &flag).unwrap();
            let mut v: Vec<String> = hits.iter().map(|h| String::from_utf8_lossy(&h.path).into_owned()).collect();
            v.sort();
            v
        };
        assert_eq!(taken("*/x"), ["a/x"]);
        assert_eq!(taken("**/x"), ["a/x", "x"]);
        assert_eq!(taken(".*/x"), [".cargo/x"]);
        assert_eq!(taken(".cargo/x"), [".cargo/x"]);
        assert_eq!(taken("*"), ["a", "x"]);
        assert_eq!(taken(".*"), [".cargo", ".hidden"]);
        assert_eq!(taken("**/.git/x"), Vec::<String>::new());
    }

    fn scratch_src() -> std::path::PathBuf {
        // Its own directory, kept by the test's thread until it ends (recipe.rs's `scratch`).
        let d = crate::recipe::tests::scratch().join("d");
        for f in ["x", "a/x", ".cargo/x", ".hidden", "a/.y/x", ".git/x"] {
            let p = d.join(f);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, "1").unwrap();
        }
        d
    }
}
