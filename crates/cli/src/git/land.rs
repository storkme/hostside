//! Land a bundle only after checking its objects in quarantine.

use super::{bundle, local::{self, LocalRepo}};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::time::{Duration, Instant};
use std::sync::atomic::{AtomicU64, Ordering};

const PREFIX: &str = "hostside-incoming-";
const LOCK: &str = "held";
static NEXT: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Landed {
    pub old: Option<String>,
    pub new: String,
    pub new_branch: bool,
    pub forced: bool,
    pub up_to_date: bool,
}

/// `refused` distinguishes a rejected input or ref update (exit 1) from a
/// failure to run git or manipulate local files (exit 3).
#[derive(Debug)]
pub struct LandError {
    pub step: &'static str,
    pub message: String,
    pub refused: bool,
}
impl std::fmt::Display for LandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.step, self.message)
    }
}
impl std::error::Error for LandError {}

fn error(step: &'static str, message: impl Into<String>, refused: bool) -> LandError {
    LandError { step, message: message.into(), refused }
}
fn io_error(step: &'static str, e: io::Error) -> LandError { error(step, e.to_string(), false) }
fn tail(bytes: &[u8]) -> String {
    let s = String::from_utf8_lossy(bytes);
    s.chars().rev().take(2048).collect::<Vec<_>>().into_iter().rev().collect::<String>().trim().to_owned()
}
fn output(c: &mut Command, step: &'static str) -> Result<Output, LandError> {
    c.output().map_err(|e| io_error(step, e))
}
fn git_failure(step: &'static str, out: &Output, refused: bool) -> LandError {
    let s = tail(&out.stderr);
    error(step, if s.is_empty() { format!("git exited {}", out.status) } else { s }, refused && out.status.code().is_some())
}
fn run(repo: &LocalRepo, args: &[&str], step: &'static str) -> Result<String, LandError> {
    local::run(&repo.dir, args).map_err(|e| error(step, e.to_string(), false))
}
fn valid_oid(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Check the branch shown by worktree list, then inspect each worktree's
/// own gitdir for a branch reserved by rebase or bisect.
fn check_worktrees(repo: &LocalRepo, reference: &str, dst: &str) -> Result<(), LandError> {
    let out = output(local::git(&repo.dir).args(["worktree", "list", "--porcelain"]), "list worktrees")?;
    if !out.status.success() { return Err(git_failure("list worktrees", &out, false)); }
    let mut path: Option<PathBuf> = None;
    let mut main_path: Option<PathBuf> = None;
    let mut first = true;
    let mut pending_path: Option<Vec<u8>> = None;
    let mut lines = out.stdout.split(|b| *b == b'\n').peekable();
    while let Some(record) = lines.next() {
        if let Some(pending) = &mut pending_path {
            let is_head = record.strip_prefix(b"HEAD ").is_some_and(|oid| {
                oid.len() == 40 && oid.iter().all(|b| b.is_ascii_hexdigit())
            }) && lines.peek().is_none_or(|next| next.is_empty() || *next == b"detached"
                || next.starts_with(b"branch ") || next.starts_with(b"locked") || next.starts_with(b"prunable"));
            if is_head || record == b"bare" {
                let worktree = PathBuf::from(std::ffi::OsString::from_vec(std::mem::take(pending)));
                if first && is_head { main_path = Some(worktree.clone()); }
                first = false;
                path = Some(worktree);
                pending_path = None;
            } else {
                pending.push(b'\n'); pending.extend_from_slice(record);
            }
            continue;
        }
        if let Some(p) = record.strip_prefix(b"worktree ") {
            pending_path = Some(p.to_vec());
        } else if record.is_empty() {
            path = None;
        } else if let Some(branch) = record.strip_prefix(b"branch ") {
            if branch == reference.as_bytes() {
                return Err(error("check branch", format!("refusing to fetch into branch '{dst}' checked out at {}", path.as_deref().unwrap_or(Path::new("(unknown)")).display()), true));
            }
        }
    }
    if let Some(main) = main_path {
        check_worktree_state(&repo.common_dir, &main, reference, dst)?;
    }
    let entries = match fs::read_dir(repo.common_dir.join("worktrees")) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io_error("find worktree git directory", e)),
    };
    for entry in entries {
        let entry = entry.map_err(|e| io_error("find worktree git directory", e))?;
        if !entry.file_type().map_err(|e| io_error("find worktree git directory", e))?.is_dir() { continue; }
        let gd = entry.path();
        let bytes = match fs::read(gd.join("gitdir")) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(io_error("find worktree git directory", e)),
        };
        let bytes = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
        let dotgit = PathBuf::from(std::ffi::OsString::from_vec(bytes.to_vec()));
        let dotgit = if dotgit.is_absolute() { dotgit } else { gd.join(dotgit) };
        let worktree = dotgit.parent().unwrap_or(Path::new("(unknown)"));
        check_worktree_state(&gd, worktree, reference, dst)?;
    }
    Ok(())
}

fn check_worktree_state(gd: &Path, worktree: &Path, reference: &str, dst: &str) -> Result<(), LandError> {
    for state in ["rebase-merge/head-name", "rebase-apply/head-name", "BISECT_START"] {
        let content = match fs::read(gd.join(state)) {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(io_error("read worktree state", e)),
        };
        let name = content.strip_suffix(b"\n").unwrap_or(&content);
        if name == reference.as_bytes() || (state == "BISECT_START" && name == dst.as_bytes()) {
            return Err(error("check branch", format!("refusing to fetch into branch '{dst}' checked out at {}", worktree.display()), true));
        }
    }
    Ok(())
}

fn old_ref(repo: &LocalRepo, reference: &str) -> Result<Option<String>, LandError> {
    let sym = output(local::git(&repo.dir).args(["symbolic-ref", "-q", reference]), "check symbolic ref")?;
    if sym.status.success() {
        return Err(error("check branch", format!("{reference} is a symbolic ref"), true));
    }
    if sym.status.code() != Some(1) { return Err(git_failure("check symbolic ref", &sym, false)); }
    // for-each-ref also works for a missing ref and does not dereference it.
    let refs = run(repo, &["for-each-ref", "--format=%(refname) %(objectname)", reference], "read branch")?;
    for line in refs.lines() {
        if let Some((name, oid)) = line.split_once(' ') {
            if name == reference { return Ok(Some(oid.to_owned())); }
        }
    }
    Ok(None)
}

/// A held quarantine is never removed by another landing's sweep.
struct Quarantine { path: PathBuf, _lock: File }
impl Drop for Quarantine { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.path); } }
fn lock(file: &File, nonblocking: bool) -> io::Result<()> {
    let op = libc::LOCK_EX | if nonblocking { libc::LOCK_NB } else { 0 };
    retry_interrupted(|| {
        // SAFETY: the descriptor is live for the duration of the call.
        if unsafe { libc::flock(file.as_raw_fd(), op) } == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
    })
}
fn retry_interrupted(mut f: impl FnMut() -> io::Result<()>) -> io::Result<()> {
    loop {
        match f() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => (),
            result => return result,
        }
    }
}
fn lock_objects(objects: &Path) -> Result<File, LandError> {
    let file = File::open(objects).map_err(|e| io_error("lock object store", e))?;
    lock(&file, false).map_err(|e| io_error("lock object store", e))?;
    Ok(file)
}
fn sweep(objects: &Path) -> Result<(), LandError> {
    // Creation holds this same lock until its per-quarantine lock is named.
    // Thus a directory without `held` here is a killed creator, not a live one.
    let _objects_lock = lock_objects(objects)?;
    for entry in fs::read_dir(objects).map_err(|e| io_error("sweep quarantines", e))? {
        let entry = entry.map_err(|e| io_error("sweep quarantines", e))?;
        if !entry.file_name().to_string_lossy().starts_with(PREFIX) { continue; }
        let p = entry.path();
        let file = match OpenOptions::new().read(true).write(true).open(p.join(LOCK)) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                match fs::remove_dir_all(&p) {
                    Ok(()) => (),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                    Err(e) => return Err(io_error("sweep quarantine", e)),
                }
                continue;
            },
            Err(e) => return Err(io_error("sweep quarantine lock", e)),
        };
        match lock(&file, true) {
            Ok(()) => match fs::remove_dir_all(&p) {
                Ok(()) => (),
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(io_error("sweep quarantine", e)),
            },
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
            Err(e) => return Err(io_error("sweep quarantine lock", e)),
        }
    }
    Ok(())
}
fn quarantine(objects: &Path) -> Result<Quarantine, LandError> {
    let _objects_lock = lock_objects(objects)?;
    let p = loop {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let p = objects.join(format!("{PREFIX}{}-{n}", std::process::id()));
        match fs::create_dir(&p) {
            Ok(()) => break p,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(io_error("create quarantine", e)),
        }
    };
    let result = (|| {
        let pending = p.join("held.new");
        let f = OpenOptions::new().read(true).write(true).create_new(true).open(&pending)?;
        lock(&f, false)?;
        fs::rename(pending, p.join(LOCK))?;
        fs::create_dir(p.join("pack"))?;
        Ok::<_, io::Error>(f)
    })();
    match result {
        Ok(f) => Ok(Quarantine { path: p, _lock: f }),
        Err(e) => { let _ = fs::remove_dir_all(&p); Err(io_error("create quarantine", e)) }
    }
}
fn in_quarantine(c: &mut Command, q: &Quarantine, repo: &LocalRepo) {
    // Git separates alternates on ':'. A C-quoted path is one entry even
    // when the repository lives in a directory containing that character.
    let mut alternate = vec![b'"'];
    for &b in repo.objects.as_os_str().as_bytes() {
        match b {
            b'"' | b'\\' => { alternate.push(b'\\'); alternate.push(b); },
            0..=31 | 127..=255 => alternate.extend_from_slice(format!("\\{b:03o}").as_bytes()),
            _ => alternate.push(b),
        }
    }
    alternate.push(b'"');
    c.env("GIT_OBJECT_DIRECTORY", &q.path)
        .env("GIT_ALTERNATE_OBJECT_DIRECTORIES", std::ffi::OsString::from_vec(alternate));
}
fn cat_commit(repo: &LocalRepo, oid: &str, q: Option<&Quarantine>, step: &'static str) -> Result<(), LandError> {
    let mut cmd = local::git(&repo.dir);
    cmd.args(["--no-replace-objects", "cat-file", "--batch-check=%(objectname) %(objecttype)"])
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Some(q) = q { in_quarantine(&mut cmd, q, repo); }
    let mut child = cmd.spawn().map_err(|e| io_error(step, e))?;
    let write_result = writeln!(child.stdin.take().expect("piped stdin"), "{oid}");
    let out = child.wait_with_output().map_err(|e| io_error(step, e))?;
    if !out.status.success() { return Err(git_failure(step, &out, false)); }
    write_result.map_err(|e| io_error(step, e))?;
    let line = String::from_utf8_lossy(&out.stdout);
    if line.trim_end() == format!("{oid} missing") { return Err(error(step, format!("{oid} is missing"), true)); }
    if line.trim_end() == format!("{oid} commit") { return Ok(()); }
    if line.starts_with(&format!("{oid} ")) { return Err(error(step, format!("{oid} is not a commit"), true)); }
    Err(error(step, format!("unexpected git cat-file response: {}", line.trim_end()), false))
}

fn header_error(e: io::Error) -> LandError {
    let refused = e.kind() == io::ErrorKind::InvalidData;
    error("read bundle header", e.to_string(), refused)
}
fn check_branch_format(out: &Output, dst: &str) -> Result<(), LandError> {
    if out.status.success() { return Ok(()); }
    Err(if out.status.code() == Some(1) { error("check branch name", format!("invalid branch name '{dst}'"), true) }
        else { git_failure("check branch name", out, false) })
}

/// Validate and land `commit` in `dst`. No working tree or index is changed.
pub fn land(repo: &LocalRepo, bundle_path: Option<&Path>, commit: &str, dst: &str, force: bool) -> Result<Landed, LandError> {
    let reference = format!("refs/heads/{dst}");
    let check = output(local::git(&repo.dir).args(["check-ref-format", &reference]), "check branch name")?;
    check_branch_format(&check, dst)?;
    check_worktrees(repo, &reference, dst)?;
    let old = old_ref(repo, &reference)?;
    if !valid_oid(commit) { return Err(error("check commit", "expected a full SHA-1 commit id", true)); }
    // Sweep before any early success too; a killed earlier landing must not leave
    // unchecked objects behind indefinitely.
    sweep(&repo.objects)?;
    if old.as_deref() == Some(commit) {
        return Ok(Landed { old, new: commit.into(), new_branch: false, forced: false, up_to_date: true });
    }
    let mut q = None;
    if let Some(path) = bundle_path {
        let mut file = File::open(path).map_err(|e| io_error("open bundle", e))?;
        let header = bundle::bundle_header(&mut file).map_err(header_error)?;
        if header.head != commit { return Err(error("read bundle header", "bundle HEAD does not match the requested commit", true)); }
        for prerequisite in &header.prerequisites {
            cat_commit(repo, prerequisite, None, "check bundle prerequisite")?;
        }
        file.seek(SeekFrom::Start(header.pack_offset as u64)).map_err(|e| io_error("read bundle pack", e))?;
        let incoming = quarantine(&repo.objects)?;
        let mut cmd = local::git(&repo.dir);
        cmd.args(["index-pack", "--strict", "--fix-thin", "--stdin"]).stdin(Stdio::from(file));
        in_quarantine(&mut cmd, &incoming, repo);
        let out = output(&mut cmd, "index bundle pack")?;
        if !out.status.success() { return Err(git_failure("index bundle pack", &out, true)); }
        cat_commit(repo, commit, Some(&incoming), "check bundle HEAD")?;
        let mut cmd = local::git(&repo.dir);
        cmd.args(["--no-replace-objects", "rev-list", "--quiet", "--objects", commit, "--not"]).args(&header.prerequisites);
        in_quarantine(&mut cmd, &incoming, repo);
        let out = output(&mut cmd, "check bundle history")?;
        if !out.status.success() { return Err(git_failure("check bundle history", &out, true)); }
        q = Some(incoming);
    } else {
        cat_commit(repo, commit, None, "check commit")?;
    }
    let mut forced = false;
    if let Some(ref previous) = old {
        let mut cmd = local::git(&repo.dir);
        cmd.args(["--no-replace-objects", "merge-base", "--is-ancestor", previous, commit]);
        if let Some(ref incoming) = q { in_quarantine(&mut cmd, incoming, repo); }
        let out = output(&mut cmd, "check fast-forward")?;
        match out.status.code() {
            Some(0) => (),
            Some(1) if force => forced = true,
            Some(1) => return Err(error("check fast-forward", format!("'{dst}' would lose commits: --force replaces it, or fetch into another branch"), true)),
            _ => return Err(git_failure("check fast-forward", &out, false)),
        }
    }
    transaction(repo, &reference, commit, old.as_deref(), q.as_ref())?;
    Ok(Landed { new_branch: old.is_none(), old, new: commit.into(), forced, up_to_date: false })
}

/// A transaction keeps its ref lock across pack promotion. Closing its stdin
/// aborts a prepared transaction; SIGTERM gives Git a chance to clean its lock.
struct Transaction { child: Child, committed: bool, commit_sent: bool, status: Option<ExitStatus> }
impl Transaction {
    fn finish(&mut self, abort: bool) -> io::Result<ExitStatus> {
        if let Some(status) = self.status { return Ok(status); }
        if let Some(mut stdin) = self.child.stdin.take() {
            if abort { let _ = stdin.write_all(b"abort\n"); let _ = stdin.flush(); }
        }
        for stage in 0..3 {
            let until = Instant::now() + Duration::from_secs(1);
            loop {
                match self.child.try_wait() {
                    Ok(Some(status)) => { self.status = Some(status); return Ok(status); }
                    Ok(None) => (),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
                if Instant::now() >= until { break; }
                std::thread::sleep(Duration::from_millis(10));
            }
            if stage == 0 {
                // SAFETY: the Child owns this PID and has not been reaped.
                unsafe { libc::kill(self.child.id() as libc::pid_t, libc::SIGTERM); }
            } else if stage == 1 { let _ = self.child.kill(); }
        }
        let status = self.child.wait()?;
        self.status = Some(status);
        Ok(status)
    }
}
impl Drop for Transaction {
    fn drop(&mut self) { let _ = self.finish(!self.committed && !self.commit_sent); }
}

#[cfg(test)]
thread_local! { static LOSE_COMMIT_REPLY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
#[cfg(test)]
thread_local! { static MOVE_AFTER_COMMIT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
fn lose_commit_reply() -> bool {
    #[cfg(test)] { LOSE_COMMIT_REPLY.with(|flag| flag.replace(false))}
    #[cfg(not(test))] { false }
}

fn transaction(repo: &LocalRepo, reference: &str, commit: &str, old: Option<&str>, q: Option<&Quarantine>) -> Result<(), LandError> {
    let _objects_lock = lock_objects(&repo.objects)?;
    let mut cmd = local::git(&repo.dir);
    cmd.args(["update-ref", "--stdin", "--no-deref"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Some(incoming) = q { in_quarantine(&mut cmd, incoming, repo); }
    let child = cmd.spawn().map_err(|e| io_error("start ref transaction", e))?;
    let mut tx = Transaction { child, committed: false, commit_sent: false, status: None };
    let mut stdout = BufReader::new(tx.child.stdout.take().expect("piped stdout"));
    let read_reply = |r: &mut BufReader<_>, expected: &str| -> io::Result<bool> {
        let mut line = String::new(); r.read_line(&mut line)?; Ok(line == expected)
    };
    let input = tx.child.stdin.as_mut().expect("piped stdin");
    if input.write_all(b"start\n").and_then(|_| input.flush()).is_err() {
        return Err(transaction_error(&mut tx, "start ref transaction"));
    }
    if !read_reply(&mut stdout, "start: ok\n").map_err(|e| io_error("start ref transaction", e))? {
        return Err(transaction_error(&mut tx, "start ref transaction"));
    }
    let input = tx.child.stdin.as_mut().expect("piped stdin");
    let change = match old { Some(o) => format!("update {reference} {commit} {o}"), None => format!("create {reference} {commit}") };
    if write!(input, "{change}\nprepare\n").and_then(|_| input.flush()).is_err() {
        return Err(transaction_error(&mut tx, "prepare ref transaction"));
    }
    if !read_reply(&mut stdout, "prepare: ok\n").map_err(|e| io_error("prepare ref transaction", e))? {
        return Err(transaction_error(&mut tx, "prepare ref transaction"));
    }
    let mut moved: Vec<(PathBuf, PathBuf)> = Vec::new();
    let result = (|| -> Result<(), LandError> {
        if let Some(incoming) = q {
            let pack = repo.objects.join("pack");
            let mut entries = fs::read_dir(incoming.path.join("pack")).map_err(|e| io_error("promote pack", e))?
                .collect::<Result<Vec<_>, _>>().map_err(|e| io_error("promote pack", e))?;
            entries.sort_by_key(|e| match e.path().extension().and_then(|s| s.to_str()) { Some("pack") => 0, Some("idx") => 2, _ => 1 });
            for entry in entries {
                let from = entry.path();
                if !matches!(from.extension().and_then(|s| s.to_str()), Some("pack" | "idx" | "rev")) { continue; }
                let to = pack.join(entry.file_name());
                // Hard-link creation is atomic and refuses to replace an existing pack.
                match fs::hard_link(&from, &to) {
                    Ok(()) => { moved.push((from.clone(), to)); fs::remove_file(&from).map_err(|e| io_error("promote pack", e))?; },
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        let metadata = fs::symlink_metadata(&to).map_err(|e| io_error("promote pack", e))?;
                        if !metadata.file_type().is_file() {
                            return Err(error("promote pack", format!("{} is not a regular file", to.display()), false));
                        }
                    },
                    Err(e) => return Err(io_error("promote pack", e)),
                }
            }
        }
        // A write error can be reported after bytes reached Git. From this
        // point on, treat the ref as potentially committed until reread.
        tx.commit_sent = true;
        let input = tx.child.stdin.as_mut().expect("piped stdin");
        if input.write_all(b"commit\n").and_then(|_| input.flush()).is_err() {
            return Err(transaction_error(&mut tx, "commit ref transaction"));
        }
        if lose_commit_reply() {
            return Err(error("commit ref transaction", "git's commit reply was lost", false));
        }
        if !read_reply(&mut stdout, "commit: ok\n").map_err(|e| io_error("commit ref transaction", e))? {
            return Err(transaction_error(&mut tx, "commit ref transaction"));
        }
        tx.committed = true;
        Ok(())
    })();
    if let Err(original) = result {
        let should_rollback = if tx.commit_sent {
            // The process must finish before the ref read: otherwise it could
            // commit just after we decide the pack is safe to remove.
            let status = tx.finish(false);
            #[cfg(test)]
            if MOVE_AFTER_COMMIT.with(|flag| flag.replace(false)) {
                assert!(status.as_ref().is_ok_and(|s| s.success()));
                local::run(&repo.dir, ["update-ref", "refs/heads/kept", commit]).unwrap();
                local::run(&repo.dir, ["update-ref", reference, old.expect("test needs old tip")]).unwrap();
            }
            matches!(status, Ok(status) if !status.success())
                && matches!(old_ref(repo, reference), Ok(value) if value.as_deref() == old)
        } else { true };
        let mut rollback_error = None;
        if should_rollback {
            for (from, to) in moved.iter().rev() {
                let undone = if from.exists() { fs::remove_file(to) } else { fs::rename(to, from) };
                if let Err(e) = undone { rollback_error = Some(e); }
            }
        }
        return match rollback_error {
            Some(e) => Err(error("roll back pack", format!("{original}; could not remove promoted pack: {e}"), false)),
            None => Err(original),
        };
    }
    Ok(())
}

fn transaction_error(tx: &mut Transaction, step: &'static str) -> LandError {
    let status = tx.finish(!tx.commit_sent);
    let mut bytes = Vec::new();
    if let Some(mut stderr) = tx.child.stderr.take() { let _ = stderr.read_to_end(&mut bytes); }
    let message = tail(&bytes);
    // Git reports name conflicts and changed expected values as fatal errors,
    // but lockfile and I/O errors at prepare are operational failures.
    let refusal = step == "prepare ref transaction"
        && matches!(status, Ok(s) if s.code().is_some_and(|code| code != 0))
        && (message.contains("reference already exists") || message.contains("but expected")
            || (message.contains(" exists; cannot create ") && !message.contains(".lock")));
    let message = if message.is_empty() {
        match status { Ok(s) => format!("git did not confirm the transaction ({s})"), Err(e) => format!("could not wait for git: {e}") }
    } else { message };
    error(step, message, refusal)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            loop {
                let n = NEXT.fetch_add(1, Ordering::Relaxed);
                let p = std::env::temp_dir().join(format!("hostside-land-test-{}-{n}", std::process::id()));
                match fs::create_dir(&p) {
                    Ok(()) => return Self(p),
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
                    Err(e) => panic!("{e}"),
                }
            }
        }
    }
    impl Drop for Temp { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }
    fn git(dir: &Path, args: &[&str]) -> String {
        local::run(dir, args).unwrap_or_else(|e| panic!("git {args:?}: {e}"))
    }
    fn git_input(dir: &Path, args: &[&str], input: &[u8]) -> String {
        let mut child = local::git(dir).args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "git {args:?}: {}", tail(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }
    fn commit(dir: &Path, text: &str) -> String {
        fs::write(dir.join("file"), text).unwrap();
        git(dir, &["add", "file"]);
        git(dir, &["-c", "user.name=Test", "-c", "user.email=test@localhost", "commit", "-qm", text]);
        git(dir, &["rev-parse", "HEAD"]).trim().to_owned()
    }
    struct Fixture { _temp: Temp, src: PathBuf, dst: PathBuf, base: String, tip: String, bundle: PathBuf }
    impl Fixture {
        fn new() -> Self {
            let t = Temp::new();
            let src = t.0.join("src");
            let dst = t.0.join("dst");
            fs::create_dir(&src).unwrap();
            git(&src, &["init", "-q", "-b", "main"]);
            let base = commit(&src, "base");
            git(&t.0, &["clone", "-q", "--no-local", src.to_str().unwrap(), dst.to_str().unwrap()]);
            let tip = commit(&src, "tip");
            let bundle = t.0.join("fetch.bundle");
            git(&src, &["bundle", "create", bundle.to_str().unwrap(), "HEAD", "--not", &base]);
            Self { _temp: t, src, dst, base, tip, bundle }
        }
        fn repo(&self) -> LocalRepo { LocalRepo::discover(&self.dst).unwrap() }
    }
    fn ref_tip(repo: &LocalRepo, branch: &str) -> Option<String> {
        old_ref(repo, &format!("refs/heads/{branch}")).unwrap()
    }
    fn snapshot(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
        fn visit(root: &Path, dir: &Path, result: &mut BTreeMap<PathBuf, Vec<u8>>) {
            for entry in fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                if path.is_dir() {
                    result.insert(path.strip_prefix(root).unwrap().to_path_buf(), Vec::new());
                    visit(root, &path, result);
                }
                else { result.insert(path.strip_prefix(root).unwrap().to_path_buf(), fs::read(path).unwrap()); }
            }
        }
        let mut result = BTreeMap::new();
        visit(dir, dir, &mut result);
        result
    }
    fn unchanged_refusal(f: &Fixture, path: Option<&Path>, tip: &str, dst: &str) -> LandError {
        let repo = f.repo();
        let before = snapshot(&repo.objects);
        let result = land(&repo, path, tip, dst, false).unwrap_err();
        assert!(result.refused, "{result:?}");
        assert_eq!(snapshot(&repo.objects), before, "objects changed after {result}");
        result
    }

    #[test]
    fn creates_fast_forwards_and_repeats_without_a_bundle() {
        let f = Fixture::new();
        let repo = f.repo();
        let created = land(&repo, Some(&f.bundle), &f.tip, "hostside/box", false).unwrap();
        assert_eq!(created, Landed { old: None, new: f.tip.clone(), new_branch: true, forced: false, up_to_date: false });
        assert_eq!(ref_tip(&repo, "hostside/box"), Some(f.tip.clone()));
        let before = snapshot(&repo.objects);
        let again = land(&repo, None, &f.tip, "hostside/box", false).unwrap();
        assert!(again.up_to_date && !again.new_branch && !again.forced);
        assert_eq!(snapshot(&repo.objects), before);
        git(&f.dst, &["update-ref", "refs/heads/fast", &f.base]);
        let fast = land(&repo, None, &f.tip, "fast", false).unwrap();
        assert_eq!(fast.old.as_deref(), Some(f.base.as_str()));
        assert!(!fast.new_branch && !fast.forced && !fast.up_to_date);
        assert_eq!(ref_tip(&repo, "fast"), Some(f.tip.clone()));
    }

    #[test]
    fn refuses_non_fast_forward_and_force_records_the_old_tip() {
        let f = Fixture::new();
        let repo = f.repo();
        git(&f.dst, &["update-ref", "refs/heads/dest", &f.base]);
        let other = commit(&f.dst, "independent");
        git(&f.dst, &["update-ref", "refs/heads/dest", &other]);
        let e = unchanged_refusal(&f, Some(&f.bundle), &f.tip, "dest");
        assert!(e.to_string().contains("--force"));
        assert_eq!(ref_tip(&repo, "dest"), Some(other.clone()));
        let landed = land(&repo, Some(&f.bundle), &f.tip, "dest", true).unwrap();
        assert!(landed.forced && !landed.new_branch);
        assert_eq!(landed.old, Some(other));
        assert_eq!(ref_tip(&repo, "dest"), Some(f.tip.clone()));
    }

    #[test]
    fn replace_refs_cannot_turn_a_divergence_into_a_fast_forward() {
        let f = Fixture::new();
        let repo = f.repo();
        land(&repo, Some(&f.bundle), &f.tip, "import", false).unwrap();
        let other = commit(&f.dst, "independent");
        git(&f.dst, &["branch", "target", &other]);
        git(&f.dst, &["replace", &f.tip, &other]);
        let err = land(&repo, None, &f.tip, "target", false).unwrap_err();
        assert_eq!(err.step, "check fast-forward");
        assert_eq!(ref_tip(&repo, "target"), Some(other));
    }

    #[test]
    fn checked_out_branch_wins_even_when_up_to_date_in_another_worktree() {
        let f = Fixture::new();
        let repo = f.repo();
        let other = f._temp.0.join("worktree with spaces");
        git(&f.dst, &["worktree", "add", "-q", "-b", "busy", other.to_str().unwrap(), &f.base]);
        let e = unchanged_refusal(&f, None, &f.base, "busy");
        assert!(e.to_string().contains("refusing to fetch into branch 'busy' checked out at"));
        assert!(e.to_string().contains(other.to_str().unwrap()));
        assert_eq!(ref_tip(&repo, "busy"), Some(f.base));
    }

    #[test]
    fn symbolic_conflicting_and_invalid_names_are_refused() {
        let f = Fixture::new();
        let repo = f.repo();
        git(&f.dst, &["symbolic-ref", "refs/heads/link", "refs/heads/main"]);
        let e = unchanged_refusal(&f, None, &f.base, "link");
        assert!(e.to_string().contains("symbolic"));
        git(&f.dst, &["branch", "hostside", &f.base]);
        let e = unchanged_refusal(&f, Some(&f.bundle), &f.tip, "hostside/box");
        assert!(e.to_string().contains("hostside"), "{e}");
        assert_eq!(ref_tip(&repo, "hostside"), Some(f.base.clone()));
        assert!(land(&repo, None, &f.base, "bad..name", false).unwrap_err().refused);
    }

    #[test]
    fn rejects_bad_headers_missing_prerequisites_and_corrupt_packs() {
        let f = Fixture::new();
        let data = fs::read(&f.bundle).unwrap();
        let repo = f.repo();
        let header = bundle::bundle_header(&data[..]).unwrap();
        let cases = [
            format!("# v2 git bundle\n{} refs/heads/main\n\n", f.tip),
            format!("# v2 git bundle\n{} HEAD\n{} HEAD\n\n", f.tip, f.tip),
            format!("# v2 git bundle\n-{} missing\n{} HEAD\n\n", "a".repeat(40), f.tip),
            format!("# v2 git bundle\n{} HEAD\n\n", f.base),
        ];
        for (i, head) in cases.iter().enumerate() {
            let path = f._temp.0.join(format!("bad-{i}.bundle"));
            let mut bytes = head.as_bytes().to_vec();
            bytes.extend_from_slice(&data[header.pack_offset..]);
            fs::write(&path, bytes).unwrap();
            unchanged_refusal(&f, Some(&path), &f.tip, "target");
            assert_eq!(ref_tip(&repo, "target"), None);
        }
        let path = f._temp.0.join("corrupt.bundle");
        let mut corrupt = data;
        let i = header.pack_offset + 12;
        corrupt[i] ^= 0xff;
        fs::write(&path, corrupt).unwrap();
        let e = unchanged_refusal(&f, Some(&path), &f.tip, "target");
        assert_eq!(e.step, "index bundle pack");
        assert_eq!(ref_tip(&repo, "target"), None);
    }

    #[test]
    fn rejects_dot_git_tree_without_leaving_any_objects() {
        let f = Fixture::new();
        let blob = git_input(&f.src, &["hash-object", "-w", "--stdin"], b"malicious");
        let tree = git_input(&f.src, &["mktree"], format!("100644 blob {}\t.git\n", blob.trim()).as_bytes());
        let commit = git_input(&f.src, &["-c", "user.name=Test", "-c", "user.email=test@localhost", "commit-tree", tree.trim(), "-p", &f.base], b"bad tree\n");
        let commit = commit.trim();
        git(&f.src, &["update-ref", "refs/heads/main", commit]);
        let bad = f._temp.0.join("evil.bundle");
        git(&f.src, &["bundle", "create", bad.to_str().unwrap(), "HEAD", "--not", &f.base]);
        let e = unchanged_refusal(&f, Some(&bad), commit, "target");
        assert_eq!(e.step, "index bundle pack", "{e}");
        assert_eq!(ref_tip(&f.repo(), "target"), None);
    }

    #[test]
    fn sweep_removes_stale_quarantine_but_not_a_locked_one() {
        let f = Fixture::new();
        let repo = f.repo();
        let stale = repo.objects.join(format!("{PREFIX}stale"));
        fs::create_dir(&stale).unwrap();
        fs::write(stale.join(LOCK), b"").unwrap();
        fs::write(stale.join("junk"), b"junk").unwrap();
        let interrupted = repo.objects.join(format!("{PREFIX}interrupted-before-lock"));
        fs::create_dir(&interrupted).unwrap();
        fs::write(interrupted.join("held.new"), b"").unwrap();
        let live = quarantine(&repo.objects).unwrap();
        land(&repo, None, &f.base, "target", false).unwrap();
        assert!(!stale.exists());
        assert!(!interrupted.exists());
        assert!(live.path.exists());
        drop(live);
    }

    #[test]
    fn works_from_a_linked_worktree() {
        let f = Fixture::new();
        let wt = f._temp.0.join("linked");
        git(&f.dst, &["worktree", "add", "-q", "-b", "other", wt.to_str().unwrap(), &f.base]);
        let repo = LocalRepo::discover(&wt).unwrap();
        assert_eq!(repo.objects, f.repo().objects);
        land(&repo, Some(&f.bundle), &f.tip, "result", false).unwrap();
        assert_eq!(ref_tip(&f.repo(), "result"), Some(f.tip));
    }

    #[test]
    fn works_in_a_bare_repository() {
        let f = Fixture::new();
        let bare = f._temp.0.join("bare.git");
        git(&f._temp.0, &["clone", "-q", "--bare", f.dst.to_str().unwrap(), bare.to_str().unwrap()]);
        let repo = LocalRepo::discover(&bare).unwrap();
        assert!(repo.bare);
        land(&repo, Some(&f.bundle), &f.tip, "result", false).unwrap();
        assert_eq!(ref_tip(&repo, "result"), Some(f.tip));
    }

    #[test]
    fn fast_forward_with_a_bundle_and_colon_in_the_repository_path() {
        let mut f = Fixture::new();
        let renamed = f._temp.0.join("destination: with a colon");
        fs::rename(&f.dst, &renamed).unwrap();
        f.dst = renamed;
        let repo = f.repo();
        git(&f.dst, &["branch", "target", &f.base]);
        let landed = land(&repo, Some(&f.bundle), &f.tip, "target", false).unwrap();
        assert_eq!(landed.old.as_deref(), Some(f.base.as_str()));
        assert!(!landed.forced && !landed.new_branch && !landed.up_to_date);
        assert_eq!(ref_tip(&repo, "target"), Some(f.tip));
    }

    #[test]
    fn concurrent_landings_share_a_pack_safely() {
        let f = Fixture::new();
        let repo = f.repo();
        let threads: Vec<_> = (0..4).map(|i| {
            let repo = repo.clone();
            let bundle = f.bundle.clone();
            let tip = f.tip.clone();
            std::thread::spawn(move || land(&repo, Some(&bundle), &tip, &format!("result-{i}"), false))
        }).collect();
        for thread in threads { assert!(thread.join().unwrap().unwrap().new_branch); }
        for i in 0..4 { assert_eq!(ref_tip(&repo, &format!("result-{i}")), Some(f.tip.clone())); }
        let out = git(&f.dst, &["fsck", "--full"]);
        assert!(!out.contains("missing"));
    }

    #[test]
    fn failed_pack_promotion_rolls_back_before_ref_commit() {
        let f = Fixture::new();
        let repo = f.repo();
        let q = quarantine(&repo.objects).unwrap();
        let incoming = q.path.join("pack");
        fs::write(incoming.join("pack-test.pack"), b"fake pack").unwrap();
        fs::write(incoming.join("pack-test.idx"), b"fake index").unwrap();
        let packs = repo.objects.join("pack");
        // A directory cannot be an already-present index. It makes promotion
        // fail after the pack moved, exercising the rollback after prepare.
        fs::create_dir(packs.join("pack-test.idx")).unwrap();
        let before = snapshot(&packs);
        let err = transaction(&repo, "refs/heads/result", &f.base, None, Some(&q)).unwrap_err();
        assert_eq!(err.step, "promote pack");
        assert_eq!(snapshot(&packs), before);
        assert!(!packs.join("pack-test.pack").exists());
        assert!(incoming.join("pack-test.pack").exists());
        assert_eq!(ref_tip(&repo, "result"), None);
        assert!(!repo.common_dir.join("refs/heads/result.lock").exists());
        land(&repo, None, &f.base, "result", false).unwrap();
        assert_eq!(ref_tip(&repo, "result"), Some(f.base));
    }

    #[test]
    fn lost_commit_reply_keeps_the_pack_referenced_by_the_committed_ref() {
        let f = Fixture::new();
        let repo = f.repo();
        LOSE_COMMIT_REPLY.with(|flag| flag.set(true));
        let e = land(&repo, Some(&f.bundle), &f.tip, "result", false).unwrap_err();
        assert!(!e.refused && e.step == "commit ref transaction");
        assert_eq!(ref_tip(&repo, "result"), Some(f.tip.clone()));
        assert_eq!(git(&f.dst, &["cat-file", "-t", &f.tip]).trim(), "commit");
        assert!(land(&repo, None, &f.tip, "result", false).unwrap().up_to_date);
    }

    #[test]
    fn moved_ref_after_commit_does_not_remove_its_pack() {
        let f = Fixture::new();
        let repo = f.repo();
        git(&f.dst, &["branch", "result", &f.base]);
        LOSE_COMMIT_REPLY.with(|flag| flag.set(true));
        MOVE_AFTER_COMMIT.with(|flag| flag.set(true));
        assert!(land(&repo, Some(&f.bundle), &f.tip, "result", false).is_err());
        assert_eq!(ref_tip(&repo, "result"), Some(f.base));
        assert_eq!(ref_tip(&repo, "kept"), Some(f.tip.clone()));
        assert_eq!(git(&f.dst, &["cat-file", "-t", &f.tip]).trim(), "commit");
    }

    #[test]
    fn stale_worktree_does_not_block_unrelated_landing() {
        let f = Fixture::new();
        let wt = f._temp.0.join("stale");
        git(&f.dst, &["worktree", "add", "-q", "-b", "stale-branch", wt.to_str().unwrap(), &f.base]);
        fs::remove_file(wt.join(".git")).unwrap();
        assert!(land(&f.repo(), None, &f.base, "unrelated", false).unwrap().new_branch);
    }

    #[test]
    fn nested_stale_worktree_still_reserves_rebasing_branch() {
        let f = Fixture::new();
        let wt = f.dst.join("nested/worktree");
        fs::create_dir_all(wt.parent().unwrap()).unwrap();
        git(&f.dst, &["worktree", "add", "-q", "-b", "busy", wt.to_str().unwrap(), &f.base]);
        commit(&wt, "on busy");
        commit(&f.dst, "on main");
        let out = local::git(&wt).args(["-c", "user.name=Test", "-c", "user.email=test@localhost", "rebase", "main"]).output().unwrap();
        assert!(!out.status.success());
        fs::remove_file(wt.join(".git")).unwrap();
        let e = land(&f.repo(), None, &f.base, "busy", false).unwrap_err();
        assert_eq!(e.step, "check branch");
        assert!(e.refused && e.to_string().contains(wt.to_str().unwrap()), "{e}");
    }

    #[test]
    fn corrupt_head_does_not_hide_the_next_worktree() {
        let f = Fixture::new();
        let first = f._temp.0.join("aaa_corrupt");
        let second = f._temp.0.join("zzz_busy");
        git(&f.dst, &["worktree", "add", "-q", "-b", "other", first.to_str().unwrap(), &f.base]);
        git(&f.dst, &["worktree", "add", "-q", "-b", "busy", second.to_str().unwrap(), &f.base]);
        let gd = git(&first, &["rev-parse", "--path-format=absolute", "--git-dir"]);
        fs::write(PathBuf::from(gd.trim_end()).join("HEAD"), b"invalid\n").unwrap();
        let e = land(&f.repo(), None, &f.base, "busy", false).unwrap_err();
        assert!(e.refused && e.to_string().ends_with(&format!("checked out at {}", second.display())), "{e}");
        assert!(!e.to_string().contains(first.to_str().unwrap()), "{e}");
    }

    #[test]
    fn rebasing_branch_in_linked_worktree_is_reserved() {
        let f = Fixture::new();
        let wt = f._temp.0.join("rebasing");
        git(&f.dst, &["worktree", "add", "-q", "-b", "busy", wt.to_str().unwrap(), &f.base]);
        commit(&wt, "on busy");
        commit(&f.dst, "on main");
        let out = local::git(&wt).args(["-c", "user.name=Test", "-c", "user.email=test@localhost", "rebase", "main"]).output().unwrap();
        assert!(!out.status.success());
        let e = land(&f.repo(), None, &f.base, "busy", false).unwrap_err();
        assert!(e.refused && e.to_string().contains(wt.to_str().unwrap()), "{e}");
    }

    #[test]
    fn bisecting_branch_in_linked_worktree_is_reserved() {
        let f = Fixture::new();
        let wt = f._temp.0.join("bisecting");
        git(&f.dst, &["worktree", "add", "-q", "-b", "busy", wt.to_str().unwrap(), &f.base]);
        commit(&wt, "middle");
        commit(&wt, "bad");
        git(&wt, &["bisect", "start", "HEAD", "HEAD~2"]);
        let e = land(&f.repo(), None, &f.base, "busy", false).unwrap_err();
        assert!(e.refused && e.to_string().contains(wt.to_str().unwrap()), "{e}");
    }

    #[test]
    fn rebase_apply_reservation_is_checked_even_with_an_attached_head() {
        let f = Fixture::new();
        let wt = f._temp.0.join("attached");
        git(&f.dst, &["worktree", "add", "-q", "-b", "other", wt.to_str().unwrap(), &f.base]);
        let wt_repo = LocalRepo::discover(&wt).unwrap();
        let gd = git(&wt, &["rev-parse", "--path-format=absolute", "--git-dir"]);
        let state = PathBuf::from(gd.trim_end()).join("rebase-apply");
        fs::create_dir(&state).unwrap();
        fs::write(state.join("head-name"), b"refs/heads/busy\n").unwrap();
        let e = land(&wt_repo, None, &f.base, "busy", false).unwrap_err();
        assert!(e.refused && e.to_string().contains(wt.to_str().unwrap()), "{e}");
    }

    #[test]
    fn worktree_listing_does_not_require_porcelain_z() {
        const CHILD: &str = "HS_LAND_OLD_WORKTREE_TEST";
        if std::env::var_os(CHILD).is_some() {
            let f = Fixture::new();
            assert!(land(&f.repo(), None, &f.base, "result", false).unwrap().new_branch);
            return;
        }
        use std::os::unix::fs::PermissionsExt;
        let temp = Temp::new();
        let wrapper = temp.0.join("git");
        fs::write(&wrapper, b"#!/usr/bin/python3\nimport os,sys\nif 'worktree' in sys.argv and '-z' in sys.argv: sys.exit(2)\nos.execv('/usr/bin/git', ['/usr/bin/git'] + sys.argv[1:])\n").unwrap();
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
        let path = std::env::join_paths(std::iter::once(temp.0.as_path()).chain(std::env::split_paths(&std::env::var_os("PATH").unwrap()).collect::<Vec<_>>().iter().map(PathBuf::as_path))).unwrap();
        let out = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "git::land::tests::worktree_listing_does_not_require_porcelain_z"])
            .env(CHILD, "1").env("PATH", path).output().unwrap();
        assert!(out.status.success(), "{} {}", tail(&out.stdout), tail(&out.stderr));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn lock_retries_interruption() {
        const CHILD: &str = "HS_LAND_FLOCK_TEST";
        static SIGNALED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        extern "C" fn signal_handler(_: libc::c_int) { SIGNALED.store(true, Ordering::SeqCst); }
        if let Some(path) = std::env::var_os(CHILD) {
            // SAFETY: a zeroed sigaction, initialized mask and handler are valid.
            unsafe {
                let mut action: libc::sigaction = std::mem::zeroed();
                action.sa_sigaction = signal_handler as *const () as usize;
                action.sa_flags = 0; // do not restart flock automatically
                libc::sigemptyset(&mut action.sa_mask);
                assert_eq!(libc::sigaction(libc::SIGUSR1, &action, std::ptr::null_mut()), 0);
            }
            let file = OpenOptions::new().read(true).write(true).open(path).unwrap();
            let tid = unsafe { libc::syscall(libc::SYS_gettid) };
            println!("LAND_FLOCK_READY {tid}"); io::stdout().flush().unwrap();
            lock(&file, false).unwrap();
            assert!(SIGNALED.load(Ordering::SeqCst));
            return;
        }
        let temp = Temp::new();
        let path = temp.0.join("lock");
        let file = OpenOptions::new().read(true).write(true).create_new(true).open(&path).unwrap();
        lock(&file, false).unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "git::land::tests::lock_retries_interruption", "--nocapture"])
            .env(CHILD, &path).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        let tid: i32 = loop {
            line.clear(); assert!(stdout.read_line(&mut line).unwrap() > 0, "child ended before lock");
            if let Some((_, value)) = line.split_once("LAND_FLOCK_READY ") { break value.trim().parse().unwrap(); }
        };
        let wait_path = format!("/proc/{}/task/{tid}/wchan", child.id());
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let wait = fs::read_to_string(&wait_path).unwrap_or_default();
            if wait.contains("lock") { break; }
            assert!(Instant::now() < deadline, "child did not block on flock: {wait}");
            std::thread::sleep(Duration::from_millis(10));
        }
        // SAFETY: both IDs belong to the live child; deliver to its blocked thread.
        assert_eq!(unsafe { libc::syscall(libc::SYS_tgkill, child.id(), tid, libc::SIGUSR1) }, 0);
        std::thread::sleep(Duration::from_millis(100));
        assert!(child.try_wait().unwrap().is_none(), "flock returned after the signal");
        assert_eq!(unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) }, 0);
        let result = child.wait_with_output().unwrap();
        assert!(result.status.success(), "{}", tail(&result.stderr));
    }

    #[test]
    fn errors_distinguish_input_rejection_from_git_and_io_failure() {
        use std::os::unix::process::ExitStatusExt;
        let status = |raw| Output { status: ExitStatus::from_raw(raw), stdout: vec![], stderr: b"git failed".to_vec() };
        assert!(check_branch_format(&status(1 << 8), "bad").unwrap_err().refused);
        assert!(!check_branch_format(&status(2 << 8), "bad").unwrap_err().refused);
        assert!(!check_branch_format(&status(libc::SIGTERM), "bad").unwrap_err().refused);
        let f = Fixture::new();
        let repo = f.repo();
        assert!(cat_commit(&repo, &"a".repeat(40), None, "test").unwrap_err().refused);
        let blob = git_input(&f.dst, &["hash-object", "-w", "--stdin"], b"blob");
        assert!(cat_commit(&repo, blob.trim(), None, "test").unwrap_err().refused);
        let mut bad = repo.clone(); bad.dir = f._temp.0.clone();
        assert!(!cat_commit(&bad, &f.base, None, "test").unwrap_err().refused);
        assert!(header_error(io::Error::from(io::ErrorKind::InvalidData)).refused);
        assert!(!header_error(io::Error::from(io::ErrorKind::PermissionDenied)).refused);
        let e = land(&repo, Some(&f._temp.0), &f.tip, "directory-bundle", false).unwrap_err();
        assert_eq!(e.step, "read bundle header");
        assert!(!e.refused);
        let lockfile = repo.common_dir.join("refs/heads/locked.lock");
        fs::write(&lockfile, b"held").unwrap();
        let e = land(&repo, None, &f.base, "locked", false).unwrap_err();
        assert_eq!(e.step, "prepare ref transaction");
        assert!(!e.refused, "{e}");
        assert!(land(&repo, None, &f.base, "bad..name", false).unwrap_err().refused);
    }

    #[test]
    fn transaction_failure_classification_accounts_for_step_and_signal() {
        fn failure(step: &'static str, script: &str) -> LandError {
            let child = Command::new("python3").args(["-c", script]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
            let mut tx = Transaction { child, committed: false, commit_sent: false, status: None };
            transaction_error(&mut tx, step)
        }
        let reject = "import sys; sys.stderr.write('reference already exists'); sys.exit(1)";
        assert!(failure("prepare ref transaction", reject).refused);
        assert!(!failure("start ref transaction", reject).refused);
        assert!(!failure("commit ref transaction", reject).refused);
        let killed = "import sys,os,signal; sys.stderr.write('reference already exists'); sys.stderr.flush(); os.kill(os.getpid(), signal.SIGKILL)";
        assert!(!failure("prepare ref transaction", killed).refused);
    }

    #[allow(clippy::zombie_processes)] // the child is killed by the test; it is not meant to be waited on
    #[test]
    fn killed_client_closes_update_ref_stdin_and_releases_lock() {
        const CHILD: &str = "HS_LAND_KILL_TEST_REPO";
        if let Some(path) = std::env::var_os(CHILD) {
            let path = PathBuf::from(path);
            let commit = std::env::var("HS_LAND_KILL_TEST_COMMIT").unwrap();
            let mut child = local::git(&path).args(["update-ref", "--stdin", "--no-deref"])
                .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
            let input = child.stdin.as_mut().unwrap();
            write!(input, "start\ncreate refs/heads/killed {commit}\nprepare\n").unwrap(); input.flush().unwrap();
            let mut stdout = BufReader::new(child.stdout.take().unwrap());
            let mut line = String::new(); stdout.read_line(&mut line).unwrap(); assert_eq!(line, "start: ok\n");
            line.clear(); stdout.read_line(&mut line).unwrap(); assert_eq!(line, "prepare: ok\n");
            println!("LAND_PREPARED"); io::stdout().flush().unwrap();
            loop { std::thread::park(); }
        }
        let f = Fixture::new();
        let repo = f.repo();
        let mut client = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "git::land::tests::killed_client_closes_update_ref_stdin_and_releases_lock", "--nocapture"])
            .env(CHILD, &f.dst).env("HS_LAND_KILL_TEST_COMMIT", &f.base)
            .stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let mut stdout = BufReader::new(client.stdout.take().unwrap());
        let mut line = String::new();
        loop { line.clear(); assert!(stdout.read_line(&mut line).unwrap() > 0, "child ended before prepare"); if line.contains("LAND_PREPARED") { break; } }
        let lockfile = repo.common_dir.join("refs/heads/killed.lock");
        assert!(lockfile.exists());
        client.kill().unwrap(); client.wait().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while lockfile.exists() && Instant::now() < deadline { std::thread::sleep(Duration::from_millis(10)); }
        assert!(!lockfile.exists(), "git left the prepared ref lock");
        assert_eq!(ref_tip(&repo, "killed"), None);
        land(&repo, None, &f.base, "killed", false).unwrap();
    }
}
