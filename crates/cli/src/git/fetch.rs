//! `hostside git fetch`: a branch of the sandbox's repository at `/work/sandbox` into a local
//! branch (SCOPE.md, *Fetch*).
//!
//! The local checks come first (git's version, the repository, the refspec, the local branch's
//! name), then the sandbox's, in one read of its repository: what `/work/sandbox` is, its git's
//! version, the branch asked for, whether it is checked out, the uncommitted files, a merge or a
//! rebase in progress. Nothing under `/work/sandbox` is ever written (I1): every git run there
//! is a read under `--no-optional-locks`, and the work of the fetch is done in a temporary
//! directory under `/tmp`, removed at every end.
//!
//! With `--uncommitted` and changes in the sandbox, one commit is made on top of the branch's
//! tip, of the working tree as `git add -A` would stage it, in that temporary directory alone (a
//! copy of the index, an object directory of its own with the sandbox's as an alternate): the
//! same work gives the same commit, so a second fetch is up to date.
//!
//! Then the bases: the commits of the fetched one's history this repository has, with a child
//! it lacks. The sandbox bundles `<commit> --not <bases>` in a temporary bare repository whose
//! one ref is `HEAD`; the bundle is read back (at most the smaller of 64 MiB and the broker's
//! `stream_byte_cap`, [`Sandbox::read_cap`]: over it, refused before it is read, since the
//! broker aborts a file's body past its own cap), and landed as `land()` does:
//! checked in a quarantine, the local branch created or moved in one ref transaction. The
//! commit already here: no bundle at all.
//!
//! Every git run in the sandbox has `core.hooksPath=/dev/null`, as every local one has
//! (local.rs): a hook on either side never runs. The exits are docs/cli.md's: 0, 1 (a refusal:
//! hostside's, git's in the sandbox, the broker's), 2 (usage, clap's), 3 (git failed), 130 (a
//! signal). A fetch changes nothing in the sandbox, so a call not answered is 1 and never 4: it
//! says which temporary files may be left.

use crate::api::{self, Client};
use crate::build::Outcome;
use crate::git::land::{self, LandError};
use crate::git::local::{self, GitError, LocalRepo};
use crate::git::push::TempDir;
use crate::git::refspec::{self, Fetch};
use crate::git::sandbox::{self, ApiSandbox, Error as SError, Sandbox, GET_MAX};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::future::Future;
use std::io::Write;
use std::path::{Path, PathBuf};
use crate::git::local::has_commits;

/// The most commits of the sandbox's history hostside lists to find what the local repository
/// already has.
pub const MAX_HISTORY: usize = 10_000;

/// The author and the committer of a snapshot of uncommitted work.
pub const SNAPSHOT_WHO: (&str, &str) = ("hostside", "hostside@localhost");

/// The message of a snapshot of uncommitted work in `name`'s repository.
pub fn snapshot_message(name: &str) -> String {
    format!("hostside: uncommitted work in {name}")
}

pub struct Request<'a> {
    /// The sandbox's name.
    pub name: &'a str,
    /// The local repository (`-C PATH`, else the current directory), absolute.
    pub dir: &'a Path,
    /// `[+][<src>][:<dst>]`: the sandbox's branch, and the local one it becomes.
    pub refspec: Option<&'a str>,
    /// `--force`: move the local branch even when it is not a fast-forward.
    pub force: bool,
    /// `--uncommitted`: the sandbox's uncommitted changes, as one commit on top.
    pub uncommitted: bool,
}

/// A fetch that ended well: what docs/cli.md's object holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Done {
    /// The commit `<dst>` is at: the sandbox's tip, or the snapshot of its uncommitted work.
    pub commit: String,
    /// The sandbox's branch, without `refs/heads/` (`HEAD` when its HEAD is detached).
    pub branch: String,
    /// The local branch's tip before: `None` when there was none.
    pub old: Option<String>,
    pub new: String,
    pub new_branch: bool,
    pub forced: bool,
    pub up_to_date: bool,
    /// The files changed or untracked in the sandbox (`status --porcelain -uall`), taken or not.
    pub uncommitted_files: u64,
    /// The sandbox's tip the snapshot is on top of, when `commit` is one.
    pub snapshot_of: Option<String>,
}

impl Done {
    pub fn to_json(&self) -> Value {
        json!({
            "outcome": "done",
            "commit": self.commit, "branch": self.branch, "old": self.old, "new": self.new,
            "new_branch": self.new_branch, "forced": self.forced, "up_to_date": self.up_to_date,
            "uncommitted_files": self.uncommitted_files,
        })
    }

    /// stderr as git prints a fetch, then the line of a snapshot.
    pub fn lines(&self, box_name: &str, dst: &str) -> Vec<String> {
        let mut l = vec![format!("From {box_name}")];
        let src = self.branch.as_str();
        if self.up_to_date {
            l.push(format!(" = [up to date]      {src} -> {dst}"));
        } else if self.new_branch {
            l.push(format!(" * [new branch]      {src} -> {dst}"));
        } else if self.forced {
            let o = self.old.as_deref().unwrap_or("");
            l.push(format!(" + {}...{} {src} -> {dst} (forced update)", short(o), short(&self.new)));
        } else if let Some(o) = &self.old {
            l.push(format!("   {}..{}  {src} -> {dst}", short(o), short(&self.new)));
        }
        if let Some(of) = &self.snapshot_of {
            let n = self.uncommitted_files;
            l.push(format!(
                "hostside: {box_name}'s uncommitted changes, {n} file{}, are the commit {} on top of {}",
                if n == 1 { "" } else { "s" }, short(&self.commit), short(of)
            ));
        }
        l.into_iter().map(|line| hostside_frame::escape_terminal(&line)).collect()
    }
}

/// A fetch that did not end well: the class of the exit, what was said, and what is known.
#[derive(Debug)]
pub struct Failed {
    pub outcome: Outcome,
    /// Said on stderr, each without the `hostside: ` prefix.
    pub lines: Vec<String>,
    /// The broker's inner `{"code", "message", ...}` when it refused.
    pub error: Option<Value>,
    /// The end of git's output when git failed in the sandbox.
    pub tail: Option<String>,
    /// The broker's refusal itself, for the caller to pass on as every command does.
    pub broker: Option<api::Error>,
    pub commit: Option<String>,
    pub branch: Option<String>,
    pub old: Option<String>,
    pub uncommitted_files: Option<u64>,
}

impl Default for Failed {
    fn default() -> Failed {
        Failed { outcome: Outcome::Refused, lines: vec![], error: None, tail: None, broker: None, commit: None, branch: None, old: None, uncommitted_files: None }
    }
}

impl Failed {
    pub fn exit(&self) -> i32 {
        self.outcome.exit() as i32
    }

    /// One shape: every key of the success, and the failure's own.
    pub fn to_json(&self) -> Value {
        json!({
            "outcome": self.outcome.word(),
            "commit": self.commit, "branch": self.branch, "old": self.old, "new": null,
            "new_branch": null, "forced": null, "up_to_date": null, "uncommitted_files": self.uncommitted_files,
            "lines": self.lines, "error": self.error, "tail": self.tail,
        })
    }
}

/// A signal: the step it came in is dropped where that is safe, and the fetch ends at 130.
struct Signalled;

/// stderr as the fetch goes, or nothing (the object says it all) with `--json`.
struct Printer {
    json: bool,
}

impl Printer {
    fn say(&mut self, s: &str) {
        if !self.json {
            let _ = writeln!(std::io::stderr(), "hostside: {}", hostside_frame::escape_terminal(s));
        }
    }

    fn plain(&mut self, s: &str) {
        if !self.json {
            let _ = writeln!(std::io::stderr(), "{}", hostside_frame::escape_terminal(s));
        }
    }
}

/// The two signals' futures: the first stops between steps, the second ends at once.
pub trait Gate: Future<Output = ()> + Unpin {}
impl<T: Future<Output = ()> + Unpin> Gate for T {}

/// The fetch as it goes: the state the object is made of, and the signal gate.
struct St<'a> {
    sb: &'a dyn Sandbox,
    name: &'a str,
    dir: PathBuf,
    refspec: Option<&'a str>,
    force: bool,
    uncommitted: bool,
    /// The local branch, as the output names it.
    dst: String,
    p: Printer,
    stopped: bool,
    again_fired: bool,
    /// The sandbox's temporary directory, to remove at every end.
    in_sandbox: Option<PathBuf>,
    /// The bundle on this machine, removed at every end.
    local: Option<TempDir>,
    #[cfg(test)]
    /// The bases the last bundle named, for the tests.
    seen_prerequisites: Option<usize>,
    f: Failed,
}

impl<'a> St<'a> {
    fn refuse(&mut self, line: impl Into<String>) -> Failed {
        self.f.outcome = Outcome::Refused;
        self.note(line);
        std::mem::take(&mut self.f)
    }

    fn fail(&mut self, line: impl Into<String>) -> Failed {
        self.f.outcome = Outcome::Failed;
        self.note(line);
        std::mem::take(&mut self.f)
    }

    fn note(&mut self, line: impl Into<String>) {
        let line = line.into();
        self.p.say(&hostside_frame::escape_terminal(&line));
        self.f.lines.push(line);
    }

    fn interrupted(&mut self) -> Failed {
        let mut f = std::mem::take(&mut self.f);
        f.outcome = Outcome::Interrupted;
        f
    }

    /// A step gated on the signal: `Signalled` when one came (the step is dropped), and
    /// nothing runs after one did.
    async fn g<T, F: Gate>(&mut self, fut: impl Future<Output = T>, stop: &mut F) -> Result<T, Signalled> {
        if self.stopped {
            return Err(Signalled);
        }
        tokio::pin!(fut);
        tokio::select! {
            biased;
            r = &mut fut => Ok(r),
            _ = stop => {
                self.stopped = true;
                Err(Signalled)
            }
        }
    }

    /// As [`St::g`], but the step is let to finish once a signal came (bounded, and a second
    /// signal ends at once): the landing is not cut in two.
    async fn g_finish<T, F: Gate, A: Gate>(&mut self, fut: impl Future<Output = T>, stop: &mut F, again: &mut A) -> Result<T, Signalled> {
        if self.stopped {
            return Err(Signalled);
        }
        tokio::pin!(fut);
        tokio::select! {
            biased;
            r = &mut fut => Ok(r),
            _ = stop => {
                self.stopped = true;
                tokio::select! {
                    biased;
                    r = &mut fut => Ok(r),
                    _ = &mut *again => { self.again_fired = true; Err(Signalled) },
                    _ = tokio::time::sleep(std::time::Duration::from_secs(600)) => Err(Signalled),
                }
            }
        }
    }

    /// One call to the sandbox, gated and read: the broker's refusal goes back to the caller
    /// (`Failed::broker`); a call not answered is 1 (nothing in the sandbox is changed by a
    /// fetch, so nothing there is unknown), and its line names the temporary files it may
    /// have left; the rest is 3.
    async fn call<T, F: Gate>(&mut self, what: &str, fut: impl Future<Output = Result<T, SError>>, stop: &mut F) -> Result<T, Failed> {
        let r = match self.g(fut, stop).await {
            Ok(r) => r,
            Err(Signalled) => return Err(self.interrupted()),
        };
        match r {
            Ok(v) => Ok(v),
            Err(e) => Err(self.read(e, what)),
        }
    }

    /// An error of the sandbox's side, read as [`St::call`] does.
    fn read(&mut self, e: SError, what: &str) -> Failed {
        match e {
            SError::Broker(e) => {
                let mut f = std::mem::take(&mut self.f);
                f.outcome = Outcome::Refused;
                f.broker = Some(e);
                f
            }
            SError::Unanswered(err) => {
                // A fetch changes nothing in the sandbox's repository, so a call not answered is
                // 1, never 4: what may be left is a temporary directory of hostside's.
                self.refuse(format!("the broker did not answer {what} ({}); nothing in the sandbox's repository was changed, and a temporary directory of hostside's may be left under {}", err.one_line(), self.sb.tmp_dir().display()))
            }
            SError::Other(s) => self.fail(s),
        }
    }

    /// Removes the sandbox's temporary directory while it can be reached, bounded; a second
    /// signal ends it.
    async fn clean_sandbox<A: Gate>(&mut self, again: &mut A) {
        if self.again_fired { return; }
        let Some(dir) = self.in_sandbox.take() else { return };
        let sb = self.sb;
        let fut = async move {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(20), sb.run(sandbox::sh("rm -rf \"$1\"\n", &[&dir.to_string_lossy()]), vec![])).await;
        };
        tokio::pin!(fut);
        tokio::select! {
            biased;
            _ = &mut fut => {}
            _ = &mut *again => {}
        }
    }

    async fn go<F: Gate, A: Gate>(&mut self, stop: &mut F, again: &mut A) -> Result<Done, Failed> {
        // 1. The local side: git's version, the repository, the refspec, the local branch's name.
        let dir = match std::fs::canonicalize(&self.dir) {
            Ok(d) => d,
            Err(_) => self.dir.clone(),
        };
        if !dir.is_dir() {
            return Err(self.refuse(format!("{}: no such directory", self.dir.display())));
        }
        let repo = match LocalRepo::discover(&dir) {
            Ok(r) => r,
            Err(e) => return Err(self.refuse(e)),
        };
        let spec = match refspec::parse_fetch(&repo, self.refspec, self.force) {
            Ok(s) => s,
            Err(e) => return Err(self.refuse(e)),
        };
        self.force = spec.force;
        self.dst = spec.dst.clone().unwrap_or_else(|| format!("hostside/{}", self.name));
        let dst = self.dst.clone();
        if let Err(e) = check_dst(&repo, &dst) {
            return Err(self.refuse(e));
        }
        self.f.branch = spec.src.clone();
        self.f.old = match old_tip(&repo, &dst) {
            Ok(o) => o,
            Err(e) => return Err(self.fail(e)),
        };

        // 2. The sandbox: one read of its repository.
        let facts = match self.probe(&spec, stop).await? {
            Ok(f) => f,
            Err(line) => return Err(self.refuse(line)),
        };
        self.f.branch = Some(facts.src_name.clone());
        self.f.commit = Some(facts.commit.clone());
        self.f.uncommitted_files = Some(facts.dirty);
        if facts.dirty > 0 && !self.uncommitted {
            let n = facts.dirty;
            self.p.say(&format!(
                "{} has uncommitted changes in {n} file{}, not fetched (`--uncommitted` takes them)",
                self.name,
                if n == 1 { "" } else { "s" }
            ));
        }

        // 3. `--uncommitted` with changes: the snapshot, made in the sandbox's temporary directory.
        if self.uncommitted {
            if let Err(line) = facts.snapshot_ok() {
                return Err(self.refuse(line));
            }
        }
        let (commit, snapshot_of) = if self.uncommitted && facts.dirty > 0 {
            let snap = match self.snapshot(&facts, stop).await {
                Ok(s) => s,
                Err(f) => return Err(f),
            };
            (snap, Some(facts.commit.clone()))
        } else {
            (facts.commit.clone(), None)
        };
        self.f.commit = Some(commit.clone());

        // 4. The commit may be here already: the ref step alone.
        let r = repo.clone();
        let c = commit.clone();
        let has = match self.g(tokio::task::spawn_blocking(move || has_commits(&r, &[c])), stop).await {
            Err(_) => return Err(self.interrupted()),
            Ok(Err(e)) => return Err(self.fail(format!("git check task failed: {e}"))),
            Ok(Ok(result)) => match result {
                Ok(h) => h,
                Err(e) => return Err(self.fail(e)),
            },
        };
        if has.contains(&commit) {
            return self.land(&repo, None, &commit, facts.dirty, snapshot_of, stop, again).await;
        }
        let history = match self.history(&facts, &commit, snapshot_of.is_some(), stop).await {
            Ok(h) => h,
            Err(f) => return Err(f),
        };
        let r = repo.clone();
        let shas = history.shas();
        let has = match self.g(tokio::task::spawn_blocking(move || has_commits(&r, &shas)), stop).await {
            Err(_) => return Err(self.interrupted()),
            Ok(Err(e)) => return Err(self.fail(format!("git check task failed: {e}"))),
            Ok(Ok(Err(e))) => return Err(self.fail(e)),
            Ok(Ok(Ok(h))) => h,
        };
        let bases = bases(&history, &has);
        if bases.is_empty() && facts.shallow.is_some() {
            return Err(self.refuse("the sandbox's history shares no commit with this repository and is shallow, so it cannot be sent whole"));
        }

        // 5. The most one read takes, from the broker's status, before the bundle is made; then
        //    the bundle, made in the sandbox's temporary directory, its size against that limit
        //    before a byte of it is read, and read back.
        let cap = match self.call("the read of the broker's status", self.sb.read_cap(), stop).await {
            Ok(Some(c)) => c,
            Ok(None) => return Err(self.refuse(STATUS_NAMES_NO_CAP)),
            Err(f) => return Err(f),
        };
        let size = match self.bundle(&facts, &commit, &bases, snapshot_of.is_some(), stop).await {
            Ok(s) => s,
            Err(f) => return Err(f),
        };
        if size > cap {
            return Err(self.refuse(over_cap(&facts.src_name, size, cap)));
        }
        let tmp = match TempDir::new("fetch").map_err(|e| self.fail(e)) {
            Ok(t) => t,
            Err(f) => return Err(f),
        };
        let path = tmp.path().join("x.bundle");
        self.local = Some(tmp);
        let bytes = match self.call("the download of the bundle", self.sb.get_file(&facts.tmp.join("x.bundle")), stop).await {
            Ok(b) => b,
            Err(f) => return Err(f),
        };
        if let Err(e) = write_private(&path, &bytes) {
            return Err(self.fail(format!("{}: {e}", path.display())));
        }
        #[cfg(test)]
        {
            self.seen_prerequisites = crate::git::bundle::bundle_header(&bytes[..]).map(|h| h.prerequisites.len()).ok();
        }
        self.land(&repo, Some(&path), &commit, facts.dirty, snapshot_of, stop, again).await
    }

    /// The sandbox's repository, read once: the facts, or the line of a refusal of the
    /// sandbox's table.
    async fn probe<F: Gate>(&mut self, spec: &Fetch, stop: &mut F) -> Result<Result<Facts, String>, Failed> {
        let work = self.sb.work_dir().to_path_buf();
        let tmp = self.sb.tmp_dir().join(format!("hostside-fetch-{}", sandbox::unique()));
        // The probe makes the directory (or may, once sent): it is removed at every end.
        self.in_sandbox = Some(tmp.clone());
        let e = match self.call(
            "the read of the sandbox's repository",
            self.sb.run(
                sandbox::sh(PROBE, &[&work.to_string_lossy(), spec.src.as_deref().unwrap_or(""), &tmp.to_string_lossy(), if self.uncommitted { "yes" } else { "no" }]),
                sandbox::git_env(&work),
            ),
            stop,
        )
        .await
        {
            Ok(e) => e,
            Err(f) => return Err(f),
        };
        if e.code != 0 {
            self.f.tail = Some(sandbox::tail(&format!("{}{}", e.stderr, e.stdout)));
            return Err(self.fail(format!("reading the sandbox's repository ended with {} there: {}", e.code, sandbox::tail(&format!("{}{}", e.stderr, e.stdout)))));
        }
        match parse_probe(&e.stdout, &work, self.name, tmp) {
            Ok(r) => Ok(r),
            Err(s) => {
                if let Some(output) = e.stdout.lines().find_map(|l| l.strip_prefix("fail status ")) {
                    self.f.tail = Some(sandbox::tail(output));
                }
                Err(self.fail(s))
            },
        }
    }

    /// One commit on top of `facts.commit`, of the working tree as `git add -A` stages it,
    /// made with nothing written under the work directory.
    async fn snapshot<F: Gate>(&mut self, facts: &Facts, stop: &mut F) -> Result<String, Failed> {
        let work = self.sb.work_dir().to_path_buf();
        let msg = snapshot_message(self.name);
        let args = [work.to_string_lossy().into_owned(), facts.tmp.to_string_lossy().into_owned(), facts.commit.clone(), facts.date.clone(), facts.objects.to_string_lossy().into_owned(), msg];
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let e = match self.call("the snapshot of the uncommitted work", self.sb.run(sandbox::sh(SNAPSHOT, &args), sandbox::git_env(&work)), stop).await {
            Ok(e) => e,
            Err(f) => return Err(f),
        };
        if e.code != 0 {
            self.f.tail = Some(sandbox::tail(&format!("{}{}", e.stderr, e.stdout)));
            return Err(self.fail(format!("the snapshot of the uncommitted work ended with {} in the sandbox: {}", e.code, sandbox::tail(&format!("{}{}", e.stderr, e.stdout)))));
        }
        match e.stdout.lines().find_map(|l| l.strip_prefix("snapshot ")).map(str::trim).filter(|s| valid_oid(s)) {
            Some(snap) => Ok(snap.to_string()),
            None => Err(self.fail(format!("the snapshot said {:?}", e.stdout.trim()))),
        }
    }

    /// The fetched commit's history as the sandbox has it.
    async fn history<F: Gate>(&mut self, facts: &Facts, commit: &str, snapshot: bool, stop: &mut F) -> Result<History, Failed> {
        let work = self.sb.work_dir().to_path_buf();
        let argv = git_no_locks(&work, &["rev-list", "--topo-order", "--parents", &format!("--max-count={}", MAX_HISTORY + 1), commit]);
        let mut env = sandbox::git_env(&work);
        if snapshot {
            env.push(("GIT_OBJECT_DIRECTORY".into(), facts.tmp.join("objects").to_string_lossy().into_owned()));
            env.push(("GIT_ALTERNATE_OBJECT_DIRECTORIES".into(), facts.objects.to_string_lossy().into_owned()));
        }
        let e = match self.call("the listing of the sandbox's history", self.sb.run(argv, env), stop).await {
            Ok(e) => e,
            Err(f) => return Err(f),
        };
        if e.code != 0 {
            self.f.tail = Some(sandbox::tail(&format!("{}{}", e.stderr, e.stdout)));
            return Err(self.fail(format!("listing the sandbox's history ended with {} there: {}", e.code, sandbox::tail(&format!("{}{}", e.stderr, e.stdout)))));
        }
        let h = match parse_history(&e.stdout) {
            Ok(h) => h,
            Err(s) => return Err(self.fail(s)),
        };
        if h.len() > MAX_HISTORY {
            return Err(self.refuse(format!(
                "`{}` in {} has over {} commits of history, more than hostside looks through to find what this repository already has",
                facts.src_name,
                self.name,
                thousands(MAX_HISTORY as u64)
            )));
        }
        Ok(h)
    }

    /// The bundle in the sandbox: its size in bytes.
    async fn bundle<F: Gate>(&mut self, facts: &Facts, commit: &str, bases: &[String], snapshot: bool, stop: &mut F) -> Result<u64, Failed> {
        let work = self.sb.work_dir().to_path_buf();
        let mut args: Vec<String> = vec![work.to_string_lossy().into_owned(), facts.tmp.to_string_lossy().into_owned(), commit.to_string(), facts.objects.to_string_lossy().into_owned(), facts.shallow.as_ref().map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|| "none".into()), if snapshot { "yes" } else { "no" }.into()];
        args.extend(bases.iter().cloned());
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let e = match self.call("the making of the bundle", self.sb.run(sandbox::sh(BUNDLE, &args), sandbox::git_env(&work)), stop).await {
            Ok(e) => e,
            Err(f) => return Err(f),
        };
        if e.code != 0 {
            self.f.tail = Some(sandbox::tail(&format!("{}{}", e.stderr, e.stdout)));
            return Err(self.fail(format!("making the bundle ended with {} in the sandbox: {}", e.code, sandbox::tail(&format!("{}{}", e.stderr, e.stdout)))));
        }
        match e.stdout.lines().find_map(|l| l.strip_prefix("bundle-size ")).map(str::trim).and_then(|s| s.parse::<u64>().ok()) {
            Some(n) => Ok(n),
            None => Err(self.fail(format!("the bundle's making said {:?}", e.stdout.trim()))),
        }
    }

    /// `land()`, never cut by a signal; its refusals are hostside's lines.
    #[allow(clippy::too_many_arguments)]
    async fn land<F: Gate, A: Gate>(&mut self, repo: &LocalRepo, bundle: Option<&Path>, commit: &str, dirty: u64, snapshot_of: Option<String>, stop: &mut F, again: &mut A) -> Result<Done, Failed> {
        let (path, commit, dst) = (bundle.map(Path::to_path_buf), commit.to_string(), self.dst.clone());
        let force = self.force;
        let landed = tokio::task::spawn_blocking({
            let (repo, dst, commit) = (repo.clone(), dst.clone(), commit.clone());
            move || land::land(&repo, path.as_deref(), &commit, &dst, force)
        });
        let r = match self.g_finish(landed, stop, again).await {
            Ok(r) => r,
            Err(Signalled) => {
                // A second signal ends at once, the landing still running: it is one ref
                // transaction, so the branch is at its old tip or at the commit, not between.
                let what = format!("whether `{dst}` was set to {} is not known: `git log -1 {dst}` shows it", short(&commit));
                self.p.say(&format!("interrupted; {what}"));
                let mut f = self.interrupted();
                f.lines.push(format!("interrupted; {what}"));
                return Err(f);
            }
        };
        let landed = match r {
            Ok(Ok(l)) => l,
            Ok(Err(e)) => return Err(self.read_land(e, &dst, repo)),
            Err(e) => return Err(self.fail(format!("a thread of this program: {e}"))),
        };
        let done = Done {
            commit: landed.new.clone(),
            branch: self.f.branch.clone().unwrap_or_default(),
            old: landed.old.clone(),
            new: landed.new,
            new_branch: landed.new_branch,
            forced: landed.forced,
            up_to_date: landed.up_to_date,
            uncommitted_files: dirty,
            snapshot_of,
        };
        if self.stopped {
            // The signal came while the landing ran, and the landing was let to finish.
            let what = if landed.up_to_date {
                format!("`{dst}` was already at {}", short(&done.commit))
            } else {
                format!("`{dst}` was set to {} before the signal was seen", short(&done.commit))
            };
            self.p.say(&format!("interrupted; {what}"));
            let mut f = self.interrupted();
            f.lines.push(format!("interrupted; {what}"));
            return Err(f);
        }
        Ok(done)
    }

    /// A refusal of `land()` in hostside's words (the snapshot's its own), or a failure (3).
    fn read_land(&mut self, e: LandError, dst: &str, repo: &LocalRepo) -> Failed {
        if !e.refused {
            return self.fail(format!("landing `{dst}` failed at {e}"));
        }
        if e.step == "check fast-forward" && self.is_snapshot(repo, dst) {
            return self.refuse(format!("`{dst}` ends in hostside's snapshot of uncommitted work, which the sandbox's history does not contain: `--force` replaces it"));
        }
        self.refuse(e.message)
    }

    /// Whether `refs/heads/<dst>`'s tip is one of hostside's snapshots for this sandbox.
    fn is_snapshot(&self, repo: &LocalRepo, dst: &str) -> bool {
        match old_tip(repo, dst) {
            Ok(Some(tip)) => is_snapshot(repo, &tip, self.name).unwrap_or(false),
            _ => false,
        }
    }
}

/// stderr as the fetch goes, then its lines; or the one object on stdout with `--json`.
fn short(s: &str) -> &str {
    s.get(..7).unwrap_or(s)
}

/// A broker's status that names no `caps.stream_byte_cap`: the most one read takes is not
/// known, so the bundle is not read (a status that cannot be read at all is a call's error, as
/// every call's is).
const STATUS_NAMES_NO_CAP: &str = "the broker's status names no `caps.stream_byte_cap`, so the most one read from a sandbox takes is not known: the bundle is not read, and nothing in this repository is changed";

/// The refusal of a bundle over `cap`, the most one read from a sandbox takes ([`Sandbox::read_cap`]):
/// the size, the limit and where it comes from, and the way out. Under [`GET_MAX`] the limit is
/// the broker's own `stream_byte_cap`, which its operator can raise; at it, nothing can. Sizes
/// are rounded (`16 MiB`) unless both would round alike, as a byte over a cap does: exact
/// bytes then, since "16 MiB over the 16 MiB" names no difference.
fn over_cap(src: &str, size: u64, cap: u64) -> String {
    let exact = crate::units::fmt_bytes(size) == crate::units::fmt_bytes(cap);
    let limit = if exact { format!("{} bytes ({})", thousands(cap), crate::units::fmt_bytes(cap)) } else { crate::units::fmt_bytes(cap) };
    let packed = format!(
        "what the sandbox has of `{src}`'s history packs to {}, over the {limit} one read from a sandbox takes",
        if exact { format!("{} bytes", thousands(size)) } else { crate::units::fmt_bytes(size) }
    );
    if cap < GET_MAX {
        format!(
            "{packed} on this broker (its `stream_byte_cap`, `hostside status`; {} at most): fetch into a repository that has more of this history, or ask for the cap to be raised",
            crate::units::fmt_bytes(GET_MAX)
        )
    } else {
        format!("{packed}: fetch into a repository that has more of this history")
    }
}


fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?.write_all(bytes)
}

pub(super) fn valid_oid(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn thousands(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    let len = s.len();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (len - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// `git --no-optional-locks -c core.hooksPath=/dev/null -C WORK ARGS...`, to run with
/// [`sandbox::git_env`]: every git read of the fetch in the sandbox takes no optional lock (an
/// agent's own `git add` at that moment would fail on `index.lock`).
fn git_no_locks(work: &Path, args: &[&str]) -> Vec<String> {
    let mut argv: Vec<String> = vec!["git".into(), "--no-optional-locks".into(), "-c".into(), "core.hooksPath=/dev/null".into(), "-C".into(), work.to_string_lossy().into_owned()];
    argv.extend(args.iter().map(|s| s.to_string()));
    argv
}

/// The local branch `<dst>`: refused as git refuses, before anything is asked of the sandbox,
/// when it is checked out in a worktree of the local repository or a symbolic ref (land()
/// checks both again, with the rest: a name that conflicts, a rebase in a worktree).
fn check_dst(repo: &LocalRepo, dst: &str) -> Result<(), String> {
    let reference = format!("refs/heads/{dst}");
    match repo.run(["symbolic-ref", "-q", &reference]) {
        Ok(_) => return Err(format!("{reference} is a symbolic ref")),
        Err(GitError { code: Some(1), .. }) => {}
        Err(e) => return Err(e.to_string()),
    }
    let out = repo.run(["worktree", "list", "--porcelain"]).map_err(|e| e.to_string())?;
    let mut path = "(unknown)";
    for line in out.lines() {
        if let Some(p) = line.strip_prefix("worktree ") {
            path = p;
        } else if line == format!("branch {reference}") {
            return Err(format!("refusing to fetch into branch '{dst}' checked out at {path}"));
        }
    }
    Ok(())
}

/// The tip of `refs/heads/<dst>`, when there is one.
fn old_tip(repo: &LocalRepo, dst: &str) -> Result<Option<String>, String> {
    let reference = format!("refs/heads/{dst}");
    let out = repo.run(["for-each-ref", "--format=%(refname) %(objectname)", &reference]).map_err(|e| e.to_string())?;
    Ok(out.lines().find_map(|l| l.split_once(' ').filter(|(n, o)| *n == reference && valid_oid(o)).map(|(_, o)| o.to_string())))
}

/// Whether `tip` is a commit of hostside's: the snapshot's message for `name`, and its committer.
fn is_snapshot(repo: &LocalRepo, tip: &str, name: &str) -> Result<bool, String> {
    let out = repo.run(["log", "-1", "--format=%s%n%cn%n%ce", tip]).map_err(|e| e.to_string())?;
    let l: Vec<&str> = out.lines().collect();
    Ok(l.len() == 3 && l[0] == snapshot_message(name) && l[1] == SNAPSHOT_WHO.0 && l[2] == SNAPSHOT_WHO.1)
}

/// Which of `shas` the local repository has, as commits.
/// The fetched commit's history as the sandbox lists it, newest first: each commit and its
/// parents the sandbox has (none past a shallow boundary).
#[derive(Debug, Default, Clone)]
struct History(Vec<(String, Vec<String>)>);

impl History {
    fn len(&self) -> usize {
        self.0.len()
    }

    fn shas(&self) -> Vec<String> {
        self.0.iter().map(|(c, _)| c.clone()).collect()
    }
}

fn parse_history(out: &str) -> Result<History, String> {
    let mut h = History::default();
    for line in out.lines() {
        let mut it = line.split(' ');
        let c = it.next().unwrap_or("").to_string();
        let ps: Vec<String> = it.map(String::from).collect();
        if !valid_oid(&c) || ps.iter().any(|p| !valid_oid(p)) {
            return Err(format!("the sandbox's history said {line:?}"));
        }
        h.0.push((c, ps));
    }
    if h.0.is_empty() {
        return Err("the sandbox's history is empty".into());
    }
    Ok(h)
}

/// The bases of the bundle: the commits of the history the local repository has, with a child
/// in it the local repository lacks (all of them: a merge can have several).
fn bases(history: &History, has: &HashSet<String>) -> Vec<String> {
    let mut set: HashSet<String> = HashSet::new();
    for (c, ps) in &history.0 {
        if has.contains(c) {
            continue;
        }
        for p in ps {
            if has.contains(p) {
                set.insert(p.clone());
            }
        }
    }
    let mut v: Vec<String> = set.into_iter().collect();
    v.sort();
    v
}

/// What the sandbox's repository holds, one read of it.
#[derive(Debug, Default, Clone)]
struct Facts {
    name: String,
    objects: PathBuf,
    format: String,
    bare: bool,
    /// The branch HEAD is on, without `refs/heads/`.
    head_branch: Option<String>,
    /// The commit to fetch.
    commit: String,
    /// The sandbox's branch as the output names it: `<src>`, HEAD's branch, or `HEAD`.
    src_name: String,
    checked_out: bool,
    /// The fetched commit's committer date, raw (`<seconds> <zone>`).
    date: String,
    dirty: u64,
    unmerged: usize,
    progress: Vec<String>,
    shallow: Option<PathBuf>,
    index: Option<PathBuf>,
    /// The fetch's temporary directory in the sandbox.
    tmp: PathBuf,
}

impl Facts {
    /// What `--uncommitted` needs of the sandbox: the working tree is the fetched branch's,
    /// the index is there, and nothing is being merged, rebased, cherry-picked or reverted.
    fn snapshot_ok(&self) -> Result<(), String> {
        if let Some(m) = self.progress.first() {
            let named = match m.as_str() {
                "MERGE_HEAD" => "a merge",
                "rebase-merge" => "a rebase",
                "rebase-apply" => "a rebase (or an am)",
                "CHERRY_PICK_HEAD" => "a cherry-pick",
                _ => "a revert",
            };
            return Err(format!(
                "the sandbox's repository is in {named} ({m}): finish or abort it there first, `hostside run {} git -C /work/sandbox status`",
                self.name
            ));
        }
        if !self.checked_out {
            return Err(match &self.head_branch {
                Some(b) => format!(
                    "`--uncommitted` takes the working tree, which is `{b}`'s (`{b}` is what {} has checked out), not `{}`'s: fetch `{b}`, or HEAD",
                    self.name, self.src_name
                ),
                None => format!(
                    "HEAD is detached in {}'s repository, so the working tree is that commit's, not `{}`'s: `--uncommitted` is for HEAD, or the branch checked out",
                    self.name, self.src_name
                ),
            });
        }
        if self.unmerged > 0 {
            return Err(format!("the sandbox's index has {} unmerged path{}: finish or abort the merge there first", self.unmerged, if self.unmerged == 1 { "" } else { "s" }));
        }
        if self.index.is_none() && self.dirty > 0 {
            return Err("the sandbox's repository has no index, so what is staged there is not known".into());
        }
        Ok(())
    }
}

/// The probe's answer: the facts, or the line of a refusal (exit 1); a line the probe could
/// not read is a failure (exit 3).
fn parse_probe(out: &str, work: &Path, name: &str, tmp: PathBuf) -> Result<Result<Facts, String>, String> {
    let mut f = Facts { tmp, name: name.to_string(), ..Default::default() };
    let mut asked = None;
    let mut src = None;
    let mut unborn = false;
    for line in out.lines() {
        if let Some(rest) = line.strip_prefix("refuse ") {
            let (code, words) = rest.split_once(' ').unwrap_or((rest, ""));
            let words = words.trim();
            let msg = match code {
                "tooyoung" => format!("the sandbox's git {words} is too old: hostside git needs {}.{} or later", local::MIN_GIT.0, local::MIN_GIT.1),
                "missing" | "empty" | "norepo" => format!("no repository at {} in {name}", work.display()),
                "notdir" => format!("{} is not a directory", work.display()),
                "dangling" => format!("{} is a symbolic link that leads nowhere", work.display()),
                "unreadable" => format!("{} cannot be read", work.display()),
                "gitfile" => format!("{} is a file, not a directory: a linked worktree's or a submodule's, which hostside does not fetch from", work.join(".git").display()),
                "bare" => format!("{} is a bare repository", work.display()),
                "nogit" => format!("{} in {name} has no git hostside can run ({words})", work.display()),
                "invalid" => format!("no repository at {} in {name}: {} is no repository ({words})", work.display(), work.join(".git").display()),
                other => format!("looking at {} in {name} said {other:?} {words}", work.display()),
            };
            return Ok(Err(msg));
        }
        if let Some(rest) = line.strip_prefix("fail ") {
            let (code, words) = rest.split_once(' ').unwrap_or((rest, ""));
            return Err(match code {
                "notmp" => format!("a temporary directory cannot be made in the sandbox ({}): {words}", f.tmp.display()),
                "status" => format!("{}'s status in the sandbox failed: {words}", work.display()),
                _ => format!("reading {} in the sandbox failed: {words}", work.display()),
            });
        }
        let (k, v) = line.split_once(' ').map(|(a, b)| (a, b.trim())).unwrap_or((line, ""));
        match k {
            "asked" => asked = Some(v.to_string()),
            "unborn" => unborn = true,
            "version" => {
                let v = v.split('.').take(2).map(|n| n.parse::<u32>()).collect::<Result<Vec<_>, _>>().ok().filter(|v| v.len() == 2);
                if let Some(v) = v {
                    let too_old = v[0] < local::MIN_GIT.0 || (v[0] == local::MIN_GIT.0 && v[1] < local::MIN_GIT.1);
                    if too_old {
                        return Ok(Err(format!("the sandbox's git {}.{} is too old: hostside git needs {}.{} or later", v[0], v[1], local::MIN_GIT.0, local::MIN_GIT.1)));
                    }
                }
            }
            "bare" => f.bare = true,
            "format" => f.format = v.to_string(),
            "head" => {
                if let Some(b) = v.strip_prefix("branch refs/heads/") {
                    f.head_branch = Some(b.to_string());
                }
            }
            "src" => src = Some(v.to_string()),
            "checkedout" => f.checked_out = v == "yes",
            "date" => f.date = v.to_string(),
            "dirty" => f.dirty = v.parse().unwrap_or(0),
            "unmerged" => f.unmerged = v.parse().unwrap_or(0),
            "progress" => f.progress.push(v.to_string()),
            "shallow" => f.shallow = (v != "none").then(|| PathBuf::from(v)),
            "objects" => f.objects = PathBuf::from(v),
            "index" => f.index = (v != "none").then(|| PathBuf::from(v)),
            _ => {}
        }
    }
    if f.format.is_empty() {
        return Err(format!("the sandbox's repository did not say its object format ({:?})", out.trim()));
    }
    if f.bare {
        return Ok(Err(format!("{} is a bare repository", work.display())));
    }
    if f.format != "sha1" {
        return Ok(Err(format!("the sandbox's repository uses {}, not sha1: not supported yet", f.format)));
    }
    let asked = asked.unwrap_or_default();
    let src = src.unwrap_or_default();
    if unborn && (asked.is_empty() || src == "none" || src.is_empty()) {
        return Ok(Err("the sandbox's repository has no commits".to_string()));
    }
    if src == "none" || src.is_empty() {
        return Ok(Err(if asked.is_empty() { "the sandbox's repository has no commits".to_string() } else { format!("the sandbox's repository has no branch `{asked}`") }));
    }
    if !valid_oid(&src) {
        return Err(format!("the sandbox's branch said {src:?}"));
    }
    f.commit = src;
    f.src_name = if asked.is_empty() { f.head_branch.clone().unwrap_or_else(|| "HEAD".into()) } else { asked };
    Ok(Ok(f))
}

/// The object on stdout, as `main` prints the broker's answers with `--json`.
fn raw(bytes: &[u8]) {
    let mut o = std::io::stdout();
    let _ = o.write_all(bytes);
    let _ = o.write_all(b"\n");
    let _ = o.flush();
}

/// One read of the sandbox's repository, without a write: what `/work/sandbox` is; its git's
/// version (below 2.32 the script stops, and hostside refuses in its own words); the branch
/// asked for; the files changed or untracked; a merge, rebase, cherry-pick or revert in
/// progress; the unmerged paths; the shallow file; the index, copied for `--uncommitted` into
/// the fetch's temporary directory. Every git read is under `--no-optional-locks`. Lines are
/// `key value...`; `refuse CODE WORDS` is a refusal of the sandbox's table, `fail CODE WORDS`
/// a failure. `$1` the work directory, `$2` the branch asked for (empty: HEAD), `$3` the
/// temporary directory, `$4` whether the index is copied.
const PROBE: &str = r#"d=$1; src=$2; t=$3; want=$4
flat() { printf '%s' "$1" | tr '\n' ' '; }
g() { git --no-optional-locks -c core.hooksPath=/dev/null -c core.fsmonitor=false -C "$d" "$@"; }
echo "asked $src"
if [ -L "$d" ] && [ ! -e "$d" ]; then echo "refuse dangling"; exit 0; fi
if [ ! -e "$d" ]; then echo "refuse missing"; exit 0; fi
if [ ! -d "$d" ]; then echo "refuse notdir"; exit 0; fi
if ! list=$(ls -A "$d" 2>/dev/null); then echo "refuse unreadable"; exit 0; fi
if [ -z "$list" ]; then echo "refuse empty"; exit 0; fi
if [ -f "$d/.git" ]; then echo "refuse gitfile"; exit 0; fi
if [ ! -d "$d/.git" ]; then
  if [ "$(git --no-optional-locks -c core.hooksPath=/dev/null -C "$d" rev-parse --is-bare-repository 2>/dev/null)" = true ]; then echo "refuse bare"; else echo "refuse norepo"; fi
  exit 0
fi
if ! v=$(git --version 2>&1); then echo "refuse nogit $(flat "$v")"; exit 0; fi
set -- $v
maj=; min=
if [ "$1" = git ] && [ "$2" = version ]; then maj=${3%%.*}; rest=${3#*.}; min=${rest%%.*}; fi
case "$maj$min" in ''|*[!0-9]*) echo "refuse nogit $(flat "$v")"; exit 0;; esac
echo "version $maj.$min"
if [ "$maj" -lt 2 ] || { [ "$maj" -eq 2 ] && [ "$min" -lt 32 ]; }; then exit 0; fi
if ! gd=$(g rev-parse --absolute-git-dir 2>&1); then echo "refuse invalid $(flat "$gd")"; exit 0; fi
echo "gitdir $gd"
if [ "$(g rev-parse --is-bare-repository)" = true ]; then echo "refuse bare"; exit 0; fi
echo "format $(g rev-parse --show-object-format)"
headn=; headc=
if headn=$(g symbolic-ref -q HEAD 2>/dev/null); then headc=$(g rev-parse --verify -q HEAD 2>/dev/null); echo "head branch $headn"
elif headc=$(g rev-parse --verify -q HEAD 2>/dev/null); then echo "head detached $headc"
else echo "head none"; fi
if [ -z "$headc" ]; then echo "unborn yes"; fi
c=
if [ -n "$src" ]; then
  if c=$(g rev-parse --verify -q "refs/heads/$src" 2>/dev/null); then echo "src $c"; else echo "src none"; fi
  if [ -n "$headn" ] && [ "$headn" = "refs/heads/$src" ]; then echo "checkedout yes"; else echo "checkedout no"; fi
else
  c=$headc
  if [ -n "$c" ]; then echo "src $c"; else echo "src none"; fi
  echo "checkedout yes"
fi
if [ -n "$c" ]; then echo "date $(g log -1 --format=%cd --date=raw "$c" 2>/dev/null)"; fi
for f in MERGE_HEAD rebase-merge rebase-apply CHERRY_PICK_HEAD REVERT_HEAD; do
  p=$(g rev-parse --path-format=absolute --git-path "$f") && [ -e "$p" ] && echo "progress $f"
done
echo "unmerged $(g ls-files -u 2>/dev/null | cut -f2- | sort -u | grep -c .)"
s=$(g rev-parse --path-format=absolute --git-path shallow); if [ -f "$s" ]; then echo "shallow $s"; else echo "shallow none"; fi
echo "objects $(g rev-parse --path-format=absolute --git-path objects)"
if ! mkdir -p "$t"; then echo "fail notmp $(flat "$t")"; exit 0; fi
i=$(g rev-parse --path-format=absolute --git-path index)
if [ -f "$i" ]; then
  echo "index $i"
  if [ "$want" = yes ]; then cp "$i" "$t/index" || { echo "fail notmp $(flat "$t/index")"; exit 0; }; fi
else echo "index none"; fi
if out=$(g -c status.showUntrackedFiles=all status --porcelain -uall 2>"$t/status.err"); then echo "dirty $(printf '%s\n' "$out" | grep -c .)"
else rc=$?; echo "fail status $(flat "$(cat "$t/status.err" 2>/dev/null)")"; fi
"#;

/// One commit on top of `$3`, of the working tree as `git add -A` stages it (untracked files
/// that are not ignored included; ignored ones not; a nested repository as a gitlink), with
/// nothing written under the work directory: the index's copy (`$t/index`, as one file, since a
/// split index would have its shared part written under the sandbox's `.git`), objects into
/// `$t/objects` with the sandbox's as an alternate, `write-tree`, `commit-tree -p`. Author and
/// committer hostside, both dates the fetched commit's committer date (`$4`, raw), the message
/// `$6`. `$1` the work directory, `$2` the temporary directory, `$5` the sandbox's objects.
const SNAPSHOT: &str = r#"d=$1; t=$2; c=$3; date=$4; objs=$5; msg=$6
export GIT_OBJECT_DIRECTORY="$t/objects" GIT_ALTERNATE_OBJECT_DIRECTORIES="$objs" GIT_INDEX_FILE="$t/index"
export GIT_AUTHOR_NAME=hostside GIT_AUTHOR_EMAIL=hostside@localhost GIT_COMMITTER_NAME=hostside GIT_COMMITTER_EMAIL=hostside@localhost GIT_AUTHOR_DATE="$date" GIT_COMMITTER_DATE="$date"
g() { git --no-optional-locks -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.splitIndex=false -c commit.gpgsign=false -C "$d" "$@"; }
mkdir -p "$t/objects" || exit 1
g update-index --no-split || exit $?
g add -A --sparse || exit $?
tree=$(g write-tree) || exit $?
snap=$(g commit-tree -p "$c" -m "$msg" "$tree") || exit $?
echo "snapshot $snap"
"#;

/// The bundle of `$3` and what the local repository lacks of its history (`HEAD --not
/// BASES...`), made in a temporary bare repository under `$2` whose objects reach the
/// sandbox's (`$4` the sandbox's objects, `$5` the shallow file to copy, or `none`; `$6`
/// whether `$2/objects`, the snapshot's, is an alternate too), so its one ref is `HEAD`.
/// Prints `bundle-size N`.
const BUNDLE: &str = r#"d=$1; t=$2; c=$3; objs=$4; shallow=$5; snap=$6; shift 6
r=$t/repo.git
git -c core.hooksPath=/dev/null init -q --bare --template= "$r" || exit $?
mkdir -p "$r/objects/info" || exit $?
printf '%s\n' "$objs" > "$r/objects/info/alternates" || exit $?
if [ "$snap" = yes ]; then printf '%s\n' "$t/objects" >> "$r/objects/info/alternates" || exit $?; fi
if [ "$shallow" != none ]; then cp "$shallow" "$r/shallow" || exit $?; fi
git --no-optional-locks -c core.hooksPath=/dev/null -C "$r" update-ref --no-deref HEAD "$c" || exit $?
if [ "$#" -gt 0 ]; then set -- HEAD --not "$@"; else set -- HEAD; fi
git --no-optional-locks -c core.hooksPath=/dev/null -C "$r" bundle create -q --version=2 "$t/x.bundle" "$@" || exit $?
echo "bundle-size $(wc -c < "$t/x.bundle")"
"#;

/// One fetch, as `main` runs it: the exits of docs/cli.md's *Both commands*, stderr as git's
/// and the lines SCOPE.md asks for, or the one object on stdout with `--json`. The broker's
/// refusal is `Err`, to pass on as every command does.
pub async fn run<F: Gate + Send, A: Gate + Send>(c: &Client, req: &Request<'_>, json_out: bool, stop: F, again: A) -> Result<i32, api::Error> {
    let api = ApiSandbox::new(c.clone(), req.name);
    run_with(&api, req, json_out, stop, again).await
}

/// As [`run`], over any sandbox (the tests').
pub async fn run_with<F: Gate, A: Gate>(sb: &dyn Sandbox, req: &Request<'_>, json_out: bool, stop: F, again: A) -> Result<i32, api::Error> {
    run_into(sb, req, json_out, stop, again, &mut raw).await
}

/// As [`run_with`], with what `--json` prints on stdout given to `emit` instead: a test
/// cannot capture another's stdout, and the lines of a refusal are in the object.
#[doc(hidden)]
pub async fn run_into<F: Gate, A: Gate>(sb: &dyn Sandbox, req: &Request<'_>, json_out: bool, mut stop: F, mut again: A, emit: &mut dyn FnMut(&[u8])) -> Result<i32, api::Error> {
    let mut st = St {
        sb,
        name: req.name,
        dir: req.dir.to_path_buf(),
        refspec: req.refspec,
        force: req.force,
        uncommitted: req.uncommitted,
        dst: String::new(),
        p: Printer { json: json_out },
        stopped: false,
        again_fired: false,
        in_sandbox: None,
        local: None,
        #[cfg(test)]
        seen_prerequisites: None,
        f: Failed::default(),
    };
    let r = st.go(&mut stop, &mut again).await;
    st.clean_sandbox(&mut again).await;
    drop(st.local.take());
    let name = st.name;
    let dst = st.dst.clone();
    match r {
        Ok(d) => {
            if json_out {
                emit(&d.to_json().to_string().into_bytes());
            } else {
                for l in d.lines(name, &dst) {
                    st.p.plain(&l);
                }
            }
            Ok(0)
        }
        Err(mut f) => {
            if let Some(e) = f.broker.take() {
                return Err(e);
            }
            if f.outcome == Outcome::Interrupted && !f.lines.iter().any(|l| l.starts_with("interrupted")) {
                note_interrupt(&mut f, &mut st.p);
            }
            if json_out {
                emit(&f.to_json().to_string().into_bytes());
            }
            Ok(f.exit())
        }
    }
}


fn note_interrupt(f: &mut Failed, p: &mut Printer) {
    let line = "interrupted; the sandbox's temporary files are removed as far as it could be reached";
    p.say(line);
    f.lines.push(line.to_string());
}

/// The readers of what a sandbox's git says, for the fuzz targets alone (`fuzz/`, built with
/// `--cfg fuzzing`): no other build has this module.
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzz {
    use std::path::Path;

    /// The commit the probe's answer names, its refusal, or its failure.
    pub fn probe(out: &str) -> Result<Result<String, String>, String> {
        super::parse_probe(out, Path::new("/work/sandbox"), "box", "/work/tmp".into()).map(|r| r.map(|f| f.commit))
    }

    /// The commits of a history, each with its parents.
    pub fn history(out: &str) -> Result<Vec<(String, Vec<String>)>, String> {
        super::parse_history(out).map(|h| h.0)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn raw_guest_json_tail_and_snapshot_refusal() {
        let raw = "bad\x1b]0;x\u{202e}";
        let facts = Facts { name: "box".into(), head_branch: Some(raw.into()), src_name: raw.into(), ..Facts::default() };
        let message = facts.snapshot_ok().unwrap_err();
        let failed = Failed { tail: Some(sandbox::tail(raw)), lines: vec![message], ..Failed::default() };
        let json = failed.to_json();
        assert_eq!(json["tail"], raw);
        assert!(json["lines"][0].as_str().unwrap().contains(raw));
        let encoded = json.to_string();
        assert!(encoded.contains("\\u001b"), "{encoded}");
        assert!(!encoded.contains("\\\\x1B"), "{encoded}");
    }

    #[test]
    fn fetch_branch_is_escaped_for_terminal() {
        let d = Done { commit: "a".repeat(40), branch: "evil\u{9b}31m\u{2066}".into(), old: None, new: "a".repeat(40), new_branch: true, forced: false, up_to_date: false, uncommitted_files: 0, snapshot_of: None };
        assert!(d.lines("box", "local")[1].contains("\\x9B31m\\u{2066}"));
    }

    #[test]
    fn interrupt_line_is_in_json() {
        let mut f = Failed::default();
        note_interrupt(&mut f, &mut Printer { json: true });
        assert!(f.to_json()["lines"][0].as_str().unwrap().starts_with("interrupted;"));
    }

    use super::*;
    use crate::git::push::TempDir;
    use crate::git::sandbox::LocalSandbox;
    use std::collections::BTreeMap;
    use std::process::Command;

    type R = Result<Result<Done, Failed>, api::Error>;

    fn ok(r: R, what: &str) -> Done {
        match r {
            Ok(Ok(d)) => d,
            Ok(Err(f)) => panic!("{what}: exit {} {:?}", f.exit(), f.lines),
            Err(e) => panic!("{what}: the broker: {e}"),
        }
    }

    fn refused(r: R, what: &str) -> Failed {
        match r {
            Ok(Err(f)) => {
                assert_eq!(f.exit(), 1, "{what}: {:?}", f.lines);
                f
            }
            Ok(Ok(d)) => panic!("{what}: not refused: {d:?}"),
            Err(e) => panic!("{what}: the broker: {e}"),
        }
    }

    fn ok_git(dir: &Path, args: &[&str]) -> String {
        let mut all: Vec<&str> = vec!["-c", "user.name=t", "-c", "user.email=t@localhost"];
        all.extend(args);
        let out = local::run(dir, &all).unwrap_or_else(|e| panic!("git {}: {e}", args.join(" ")));
        out.trim_end().to_string()
    }

    fn commit(dir: &Path, msg: &str) {
        ok_git(dir, &["add", "-A"]);
        ok_git(dir, &["commit", "-q", "-m", msg]);
    }

    /// A local repository of `n` commits on `main`, the commit `i` adding `f{i}`.
    fn local_repo(n: usize) -> (TempDir, LocalRepo) {
        let t = TempDir::new("local").unwrap();
        let dir = t.path().join("r");
        std::fs::create_dir_all(&dir).unwrap();
        ok_git(&dir, &["init", "-q", "-b", "main"]);
        for i in 0..n {
            std::fs::write(dir.join(format!("f{i}")), format!("content {i}\n")).unwrap();
            commit(&dir, &format!("commit {i}"));
        }
        let r = LocalRepo::discover(&dir).unwrap();
        (t, r)
    }

    fn sb_env(sb: &LocalSandbox) -> Command {
        let mut c = Command::new("git");
        c.args(["-c", "core.hooksPath=/dev/null", "-C"]).arg(sb.work_dir()).env_clear().env("PATH", std::env::var_os("PATH").unwrap()).env("HOME", "/nonexistent").env("GIT_CONFIG_NOSYSTEM", "1").env("GIT_CEILING_DIRECTORIES", sb.work_dir().parent().unwrap());
        c
    }

    /// The sandbox's git, as its user runs it.
    fn sb_git(sb: &LocalSandbox, args: &[&str]) -> String {
        let out = sb_env(sb).args(args).output().unwrap();
        assert!(out.status.success(), "git {} in the sandbox: {}", args.join(" "), String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).trim_end().to_string()
    }

    /// A commit made in the sandbox, as its user would: `MSG.txt` added, and whatever else
    /// is there.
    fn sb_commit(sb: &LocalSandbox, msg: &str) {
        std::fs::write(sb.work_dir().join(format!("{msg}.txt")), format!("{msg}\n")).unwrap();
        sb_git(sb, &["add", "-A"]);
        let out = sb_env(sb).args(["-c", "user.name=s", "-c", "user.email=s@localhost", "commit", "-q", "-m", msg]).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    }

    /// The sandbox's repository: a clone of `local` at `/work/sandbox`, `main` checked out.
    fn sandbox_repo(sb: &LocalSandbox, local: &Path) {
        let out = Command::new("git").args(["clone", "-q", "--no-local"]).arg(local).arg(sb.work_dir()).env_clear().env("PATH", std::env::var_os("PATH").unwrap()).env("HOME", "/nonexistent").env("GIT_CONFIG_NOSYSTEM", "1").output().unwrap();
        assert!(out.status.success(), "clone: {:?}", out.status);
    }

    /// Every file under `dir` with a hash of its bytes: the sandbox's `.git` and work tree,
    /// byte for byte.
    fn tree_hash(dir: &Path) -> BTreeMap<PathBuf, u64> {
        fn visit(dir: &Path, out: &mut BTreeMap<PathBuf, u64>) {
            for e in std::fs::read_dir(dir).unwrap() {
                let e = e.unwrap();
                if e.file_type().unwrap().is_dir() {
                    visit(&e.path(), out);
                } else {
                    let b = std::fs::read(e.path()).unwrap();
                    use std::hash::{Hash, Hasher};
                    let mut h = std::collections::hash_map::DefaultHasher::new();
                    b.hash(&mut h);
                    out.insert(e.path(), h.finish());
                }
            }
        }
        let mut out = BTreeMap::new();
        visit(dir, &mut out);
        out
    }

    /// Nothing of hostside's under the sandbox's `/tmp`, and no ref of its making.
    fn no_leftovers(sb: &LocalSandbox) {
        let left: Vec<String> = std::fs::read_dir(sb.tmp_dir()).unwrap().filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("hostside-fetch-")).collect();
        assert!(left.is_empty(), "temporary files are left: {left:?}");
        let refs = sb_git(sb, &["for-each-ref", "--format=%(refname)", "refs/hostside/"]);
        assert!(refs.trim().is_empty(), "a temporary ref is left: {refs}");
    }

    fn st<'a>(sb: &'a LocalSandbox, dir: &Path, refspec: Option<&'a str>, force: bool, uncommitted: bool) -> St<'a> {
        St {
            sb,
            name: "sw-test-1",
            dir: dir.to_path_buf(),
            refspec,
            force,
            uncommitted,
            dst: String::new(),
            p: Printer { json: true },
            stopped: false,
        again_fired: false,
            in_sandbox: None,
            local: None,
            seen_prerequisites: None,
            f: Failed::default(),
        }
    }

    /// One fetch as the tests run it: the outcome, and the bases of its bundle.
    async fn go(sb: &LocalSandbox, dir: &Path, refspec: Option<&str>, force: bool, uncommitted: bool) -> (Result<Done, Failed>, Option<usize>) {
        let mut s = st(sb, dir, refspec, force, uncommitted);
        let r = tokio::time::timeout(std::time::Duration::from_secs(25), s.go(&mut std::future::pending(), &mut std::future::pending())).await.expect("fetch timed out");
        s.clean_sandbox(&mut std::future::pending()).await;
        drop(s.local.take());
        (r, s.seen_prerequisites)
    }

    async fn fetch(sb: &LocalSandbox, dir: &Path, refspec: Option<&str>, force: bool, uncommitted: bool) -> R {
        let (r, _) = go(sb, dir, refspec, force, uncommitted).await;
        Ok(r)
    }

    #[tokio::test]
    async fn a_fetch_brings_the_sandboxs_commits_into_a_local_branch() {
        let (t, repo) = local_repo(3);
        let sb = LocalSandbox::new().unwrap();
        sandbox_repo(&sb, &repo.dir);
        sb_commit(&sb, "s1");
        sb_commit(&sb, "s2");
        let head = sb_git(&sb, &["rev-parse", "HEAD"]);
        let main = ok_git(&repo.dir, &["rev-parse", "main"]);

        let d = ok(fetch(&sb, &repo.dir, None, false, false).await, "first");
        assert_eq!((d.commit.as_str(), d.branch.as_str(), d.old.as_deref(), d.new.as_str()), (head.as_str(), "main", None, head.as_str()));
        assert!((d.new_branch, d.forced, d.up_to_date) == (true, false, false), "{d:?}");
        assert_eq!(d.uncommitted_files, 0);
        assert!(d.snapshot_of.is_none());
        assert_eq!(ok_git(&repo.dir, &["rev-parse", "hostside/sw-test-1"]), head);
        assert_eq!(ok_git(&repo.dir, &["show", "hostside/sw-test-1:s2.txt"]), "s2");
        assert_eq!(ok_git(&repo.dir, &["rev-parse", "main"]), main, "the local main is not moved");
        assert_eq!(ok_git(&repo.dir, &["rev-list", "--count", "hostside/sw-test-1"]), "5");
        assert_eq!(d.lines("sw-test-1", "hostside/sw-test-1"), ["From sw-test-1", " * [new branch]      main -> hostside/sw-test-1"]);
        let j = d.to_json();
        assert_eq!((j["outcome"].clone(), j["old"].clone(), j["new_branch"].clone(), j["up_to_date"].clone(), j["uncommitted_files"].clone()), (json!("done"), Value::Null, json!(true), json!(false), json!(0)));
        assert_eq!(j.as_object().unwrap().len(), 9);

        // Again: up to date, with the probe alone (no bundle).
        sb.reset_calls();
        let d = ok(fetch(&sb, &repo.dir, None, false, false).await, "second");
        assert!(d.up_to_date && !d.new_branch && !d.forced && d.old.as_deref() == Some(head.as_str()), "{d:?}");
        assert_eq!(d.lines("sw-test-1", "hostside/sw-test-1"), ["From sw-test-1", " = [up to date]      main -> hostside/sw-test-1"]);
        assert_eq!(sb.calls(), 2, "the probe and the removal of its directory");

        // The sandbox moves on: a fast-forward.
        sb_commit(&sb, "s3");
        let new = sb_git(&sb, &["rev-parse", "HEAD"]);
        let d = ok(fetch(&sb, &repo.dir, None, false, false).await, "third");
        assert_eq!((d.old.as_deref(), d.new.as_str()), (Some(head.as_str()), new.as_str()));
        assert!(!d.new_branch && !d.forced && !d.up_to_date, "{d:?}");
        assert_eq!(d.lines("sw-test-1", "hostside/sw-test-1"), vec!["From sw-test-1".to_string(), format!("   {}..{}  main -> hostside/sw-test-1", &head[..7], &new[..7])]);

        // A refspec into a local branch of its own; a detached HEAD names HEAD; `<src>` names itself.
        ok(fetch(&sb, &repo.dir, Some("main:refs/heads/x/y"), false, false).await, "refspec");
        assert_eq!(ok_git(&repo.dir, &["rev-parse", "x/y"]), new);
        sb_git(&sb, &["checkout", "-q", "--detach", "HEAD"]);
        let d = ok(fetch(&sb, &repo.dir, None, false, false).await, "detached");
        assert_eq!(d.branch, "HEAD");
        assert!(d.up_to_date);
        let d = ok(fetch(&sb, &repo.dir, Some("main"), false, false).await, "src");
        assert_eq!(d.branch, "main");
        assert!(d.up_to_date);
        no_leftovers(&sb);
        drop(t);
    }

    #[tokio::test]
    async fn what_is_not_a_repository_is_refused_by_name() {
        let (t, repo) = local_repo(2);
        for (make, word) in [
            (0u8, "no repository at"),
            (1, "is not a directory"),
            (2, "is a file, not a directory"),
            (3, "is a bare repository"),
            (4, "is a symbolic link that leads nowhere"),
            (5, "no repository at"),
            (6, "is no repository"),
            (7, "sha256"),
        ] {
            let sb = LocalSandbox::new().unwrap();
            let w = sb.work_dir().to_path_buf();
            match make {
                0 => {}
                1 => {
                    std::fs::create_dir_all(w.parent().unwrap()).unwrap();
                    std::fs::write(&w, "a file").unwrap();
                }
                2 => {
                    std::fs::create_dir_all(&w).unwrap();
                    std::fs::write(w.join(".git"), "gitdir: /elsewhere").unwrap();
                }
                3 => {
                    Command::new("git").args(["init", "-q", "--bare"]).arg(&w).output().unwrap();
                }
                4 => {
                    std::fs::create_dir_all(w.parent().unwrap()).unwrap();
                    std::os::unix::fs::symlink("/nowhere-at-all", &w).unwrap();
                }
                5 => {
                    std::fs::create_dir_all(&w).unwrap();
                    std::fs::write(w.join("readme.txt"), "x").unwrap();
                }
                6 => std::fs::create_dir_all(w.join(".git")).unwrap(),
                _ => {
                    Command::new("git").args(["init", "-q", "--object-format=sha256"]).arg(&w).output().unwrap();
                }
            }
            let f = refused(fetch(&sb, &repo.dir, None, false, false).await, word);
            assert!(f.lines[0].contains(word), "{word}: {:?}", f.lines);
            assert_eq!(f.to_json()["outcome"], "refused");
            // The probe alone; a repository read to its object format had its directory made,
            // which is removed (one call more).
            assert!((1..=2).contains(&sb.calls()), "{word}: {} calls", sb.calls());
            sb.remove();
        }
        // An empty directory.
        let sb = LocalSandbox::new().unwrap();
        std::fs::create_dir_all(sb.work_dir()).unwrap();
        let f = refused(fetch(&sb, &repo.dir, None, false, false).await, "empty");
        assert!(f.lines[0].contains("no repository at"), "{:?}", f.lines);
        sb.remove();
        // An unborn HEAD: no commits, with or without --uncommitted; a branch that is not there.
        let sb = LocalSandbox::new().unwrap();
        Command::new("git").args(["init", "-q", "-b", "main"]).arg(sb.work_dir()).output().unwrap();
        std::fs::write(sb.work_dir().join("staged.txt"), "x").unwrap();
        sb_git(&sb, &["add", "-A"]);
        let f = refused(fetch(&sb, &repo.dir, None, false, false).await, "unborn");
        assert!(f.lines[0].contains("has no commits"), "{:?}", f.lines);
        let f = refused(fetch(&sb, &repo.dir, None, false, true).await, "unborn, --uncommitted");
        assert!(f.lines[0].contains("has no commits"), "{:?}", f.lines);
        let f = refused(fetch(&sb, &repo.dir, Some("other"), false, false).await, "no such branch");
        assert!(f.lines[0].contains("has no commits"), "{:?}", f.lines);
        assert_eq!(f.to_json()["branch"], "other");
        sb.remove();
        drop(t);
    }

    #[tokio::test]
    async fn the_local_branch_table() {
        let (t, repo) = local_repo(3);
        let sb = LocalSandbox::new().unwrap();
        sandbox_repo(&sb, &repo.dir);
        sb_commit(&sb, "s1");
        let head = sb_git(&sb, &["rev-parse", "HEAD"]);
        // No local repository, a bad refspec: nothing is asked of the sandbox.
        let f = refused(fetch(&sb, Path::new("/nonexistent"), None, false, false).await, "no such directory");
        assert!(f.lines[0].contains("/nonexistent: no such directory"), "{:?}", f.lines);
        refused(fetch(&sb, &repo.dir, Some("a..b"), false, false).await, "bad refspec");
        assert_eq!(sb.calls(), 0);
        // Checked out in the main worktree, then in a linked one.
        let f = refused(fetch(&sb, &repo.dir, Some("main:main"), false, false).await, "checked out");
        assert!(f.lines[0].contains("refusing to fetch into branch 'main' checked out at"), "{:?}", f.lines);
        assert_eq!(sb.calls(), 0, "nothing asked of the sandbox");
        let wt = t.path().join("wt");
        ok_git(&repo.dir, &["worktree", "add", "-q", &wt.to_string_lossy(), "-b", "topic"]);
        assert!(wt.is_dir());
        let f = refused(fetch(&sb, &repo.dir, Some("main:topic"), false, false).await, "checked out in a worktree");
        assert!(f.lines[0].contains(&format!("refusing to fetch into branch 'topic' checked out at {}", wt.canonicalize().unwrap().display())), "{:?}", f.lines);
        // A symbolic ref; a name that conflicts with a branch.
        ok_git(&repo.dir, &["symbolic-ref", "refs/heads/sym", "refs/heads/main"]);
        let f = refused(fetch(&sb, &repo.dir, Some("main:sym"), false, false).await, "symbolic");
        assert!(f.lines[0].contains("refs/heads/sym is a symbolic ref"), "{:?}", f.lines);
        ok_git(&repo.dir, &["branch", "hostside"]);
        let f = refused(fetch(&sb, &repo.dir, None, false, false).await, "conflict");
        assert!(f.lines[0].contains("hostside/sw-test-1") && f.lines[0].contains("hostside"), "{:?}", f.lines);
        assert!(!local::run(&repo.dir, ["rev-parse", "--verify", "-q", "refs/heads/hostside/sw-test-1"]).is_ok());
        ok_git(&repo.dir, &["branch", "-D", "hostside"]);
        // Not a fast-forward: refused with the way out; forced, it lands and the line says so.
        ok(fetch(&sb, &repo.dir, Some("main:apart"), false, false).await, "apart");
        std::fs::write(repo.dir.join("apart"), "apart\n").unwrap();
        commit(&repo.dir, "apart");
        ok_git(&repo.dir, &["branch", "-f", "apart", "main"]);
        sb_commit(&sb, "s2");
        let new = sb_git(&sb, &["rev-parse", "HEAD"]);
        let f = refused(fetch(&sb, &repo.dir, Some("main:apart"), false, false).await, "not a fast-forward");
        assert!(f.lines[0].contains("'apart' would lose commits: --force replaces it, or fetch into another branch"), "{:?}", f.lines);
        assert_eq!(ok_git(&repo.dir, &["rev-parse", "apart"]), ok_git(&repo.dir, &["rev-parse", "main"]));
        let d = ok(fetch(&sb, &repo.dir, Some("main:apart"), true, false).await, "forced");
        assert!(d.forced && !d.new_branch && !d.up_to_date && d.commit == new, "{d:?}");
        assert_eq!(d.old.as_deref(), Some(main_of(&repo).as_str()));
        assert_eq!(d.lines("sw-test-1", "apart"), vec!["From sw-test-1".to_string(), format!(" + {}...{} main -> apart (forced update)", &main_of(&repo)[..7], &new[..7])]);
        let d = ok(fetch(&sb, &repo.dir, Some("+main:apart"), false, false).await, "+ refspec");
        assert!(d.up_to_date);
        let _ = head;
        no_leftovers(&sb);
        drop(t);
    }

    fn main_of(repo: &LocalRepo) -> String {
        repo.run(["rev-parse", "main"]).unwrap().trim_end().to_string()
    }

    #[tokio::test]
    async fn uncommitted_work_is_counted_or_taken_as_one_commit() {
        let (t, repo) = local_repo(3);
        let sb = LocalSandbox::new().unwrap();
        sandbox_repo(&sb, &repo.dir);
        sb_commit(&sb, "s1");
        let head = sb_git(&sb, &["rev-parse", "HEAD"]);
        // A modified tracked file, an untracked file, a file in an untracked directory, an
        // untracked .gitignore and a file it ignores.
        std::fs::write(sb.work_dir().join("f1"), "changed\n").unwrap();
        std::fs::write(sb.work_dir().join("new.txt"), "new\n").unwrap();
        std::fs::create_dir_all(sb.work_dir().join("dir")).unwrap();
        std::fs::write(sb.work_dir().join("dir/nested.txt"), "nested\n").unwrap();
        std::fs::write(sb.work_dir().join(".gitignore"), "ignored.txt\n").unwrap();
        std::fs::write(sb.work_dir().join("ignored.txt"), "ignored\n").unwrap();

        // Without the flag: the commits come, the changes are counted and said, not taken.
        let d = ok(fetch(&sb, &repo.dir, None, false, false).await, "counted");
        assert_eq!((d.uncommitted_files, d.commit.as_str()), (4, head.as_str()));
        assert!(d.snapshot_of.is_none());
        assert_eq!(d.lines("sw-test-1", "hostside/sw-test-1"), ["From sw-test-1", " * [new branch]      main -> hostside/sw-test-1"]);
        assert!(!local::run(&repo.dir, ["cat-file", "-e", "hostside/sw-test-1:new.txt"]).is_ok());

        // With it: one commit on top, of the work tree as `git add -A` stages it.
        let before = tree_hash(sb.work_dir());
        let d = ok(fetch(&sb, &repo.dir, None, false, true).await, "taken");
        assert_eq!(d.uncommitted_files, 4);
        assert_eq!(d.snapshot_of.as_deref(), Some(head.as_str()));
        assert_ne!(d.commit, head);
        assert_eq!(ok_git(&repo.dir, &["rev-parse", "hostside/sw-test-1"]), d.commit);
        assert_eq!(ok_git(&repo.dir, &["rev-parse", &format!("{}^", d.commit)]), head);
        assert_eq!(ok_git(&repo.dir, &["show", &format!("{}:new.txt", d.commit)]), "new");
        assert_eq!(ok_git(&repo.dir, &["show", &format!("{}:dir/nested.txt", d.commit)]), "nested");
        assert_eq!(ok_git(&repo.dir, &["show", &format!("{}:f1", d.commit)]), "changed");
        assert!(!local::run(&repo.dir, ["cat-file", "-e", &format!("{}:ignored.txt", d.commit)]).is_ok(), "an ignored file is not taken");
        assert_eq!(ok_git(&repo.dir, &["show", "-s", "--format=%an%n%ae%n%cn%n%ce", &d.commit]), "hostside\nhostside@localhost\nhostside\nhostside@localhost");
        assert_eq!(ok_git(&repo.dir, &["show", "-s", "--format=%s", &d.commit]), "hostside: uncommitted work in sw-test-1");
        assert_eq!(ok_git(&repo.dir, &["show", "-s", "--format=%cd", "--date=raw", &d.commit]), ok_git(&repo.dir, &["show", "-s", "--format=%cd", "--date=raw", &head]));
        assert_eq!(d.lines("sw-test-1", "hostside/sw-test-1"), vec!["From sw-test-1".to_string(), format!("   {}..{}  main -> hostside/sw-test-1", &head[..7], &d.commit[..7]), format!("hostside: sw-test-1's uncommitted changes, 4 files, are the commit {} on top of {}", &d.commit[..7], &head[..7])]);
        // The sandbox's `.git` and work tree: byte for byte as they were.
        assert_eq!(tree_hash(sb.work_dir()), before);

        // The same work again: the same commit, up to date, and still nothing written there.
        let d2 = ok(fetch(&sb, &repo.dir, None, false, true).await, "again");
        assert!(d2.up_to_date && d2.new == d.commit && d2.snapshot_of.as_deref() == Some(head.as_str()), "{d2:?}");
        assert_eq!(d2.lines("sw-test-1", "hostside/sw-test-1"), vec!["From sw-test-1".to_string(), " = [up to date]      main -> hostside/sw-test-1".to_string(), format!("hostside: sw-test-1's uncommitted changes, 4 files, are the commit {} on top of {}", &d.commit[..7], &head[..7])]);
        assert_eq!(tree_hash(sb.work_dir()), before);

        // The work changes: a new snapshot, next to the old one; the old tip is a snapshot of
        // hostside's, which the sandbox's history does not hold: the refusal says so.
        std::fs::write(sb.work_dir().join("new.txt"), "newer\n").unwrap();
        let f = refused(fetch(&sb, &repo.dir, None, false, true).await, "a second snapshot");
        assert!(f.lines[0].contains("`hostside/sw-test-1` ends in hostside's snapshot of uncommitted work, which the sandbox's history does not contain: `--force` replaces it"), "{:?}", f.lines);
        let d3 = ok(fetch(&sb, &repo.dir, Some("+HEAD"), false, true).await, "forced snapshot");
        assert!(d3.forced && d3.old.as_deref() == Some(d.commit.as_str()) && d3.commit != d.commit, "{d3:?}");
        assert_eq!(ok_git(&repo.dir, &["show", &format!("{}:new.txt", d3.commit)]), "newer");

        // A tracked file that is ignored afterwards is tracked still: its change is taken.
        let sb2 = LocalSandbox::new().unwrap();
        sandbox_repo(&sb2, &repo.dir);
        sb_commit(&sb2, "s1");
        std::fs::write(sb2.work_dir().join("kept.log"), "first\n").unwrap();
        sb_commit(&sb2, "kept");
        std::fs::write(sb2.work_dir().join(".gitignore"), "kept.log\n").unwrap();
        sb_commit(&sb2, "ignore");
        std::fs::write(sb2.work_dir().join("kept.log"), "second\n").unwrap();
        let d = ok(fetch(&sb2, repo2_of(&repo).dir.as_path(), Some("main:kept-branch"), false, true).await, "tracked but ignored");
        assert_eq!(d.uncommitted_files, 1);
        assert_eq!(ok_git(repo2_of(&repo).dir.as_path(), &["show", &format!("{}:kept.log", d.commit)]), "second");
        // `--uncommitted` with another `<src>` than the one checked out: refused.
        sb_git(&sb2, &["checkout", "-q", "-b", "side", "main~1"]);
        let f = refused(fetch(&sb2, repo2_of(&repo).dir.as_path(), Some("main:other"), false, true).await, "other src");
        assert!(f.lines[0].contains("`--uncommitted` takes the working tree, which is `side`'s (`side` is what sw-test-1 has checked out), not `main`'s: fetch `side`, or HEAD"), "{:?}", f.lines);
        sb.remove();
        sb2.remove();
        drop(t);
    }

    fn repo2_of(repo: &LocalRepo) -> LocalRepo {
        repo.clone()
    }

    #[tokio::test]
    async fn a_merge_or_a_rebase_in_progress_is_refused_with_uncommitted() {
        let (t, repo) = local_repo(1);
        let sb = LocalSandbox::new().unwrap();
        sandbox_repo(&sb, &repo.dir);
        sb_git(&sb, &["checkout", "-q", "-b", "side"]);
        std::fs::write(sb.work_dir().join("f0"), "side\n").unwrap();
        sb_commit(&sb, "side");
        sb_git(&sb, &["checkout", "-q", "main"]);
        std::fs::write(sb.work_dir().join("f0"), "main\n").unwrap();
        sb_commit(&sb, "main");
        let main = sb_git(&sb, &["rev-parse", "HEAD"]);
        let side = sb_git(&sb, &["rev-parse", "side"]);
        let base = sb_git(&sb, &["rev-parse", "main~1"]);

        // A merge in progress, with unmerged entries: the commits come without the flag.
        let id = ["-c", "user.name=s", "-c", "user.email=s@localhost"];
        let out = sb_env(&sb).args(id).args(["merge", "side"]).output().unwrap();
        assert!(!out.status.success());
        assert!(sb.work_dir().join(".git/MERGE_HEAD").exists(), "{}", String::from_utf8_lossy(&out.stderr));
        let d = ok(fetch(&sb, &repo.dir, None, false, false).await, "in a merge, commits only");
        assert_eq!(d.commit, main);
        assert!(d.uncommitted_files >= 1);
        let f = refused(fetch(&sb, &repo.dir, None, false, true).await, "in a merge");
        assert!(f.lines[0].contains("the sandbox's repository is in a merge (MERGE_HEAD): finish or abort it there first, `hostside run sw-test-1 git -C /work/sandbox status`"), "{:?}", f.lines);

        // Unmerged entries alone (a read-tree with a conflict): refused with their count.
        sb_git(&sb, &["merge", "--abort"]);
        sb_git(&sb, &["read-tree", "-m", &base, &main, &side]);
        assert!(!sb.work_dir().join(".git/MERGE_HEAD").exists());
        let f = refused(fetch(&sb, &repo.dir, None, false, true).await, "unmerged");
        assert!(f.lines[0].contains("the sandbox's index has 1 unmerged path: finish or abort the merge there first"), "{:?}", f.lines);
        let d = ok(fetch(&sb, &repo.dir, None, false, false).await, "unmerged, commits only");
        assert!(d.up_to_date);
        sb_git(&sb, &["reset", "-q", "--hard", "HEAD"]);

        // A rebase in progress.
        sb_git(&sb, &["checkout", "-q", "-b", "rb", "main~1"]);
        std::fs::write(sb.work_dir().join("f0"), "rb\n").unwrap();
        sb_commit(&sb, "rb");
        assert!(!sb_env(&sb).args(id).args(["rebase", "main"]).output().unwrap().status.success());
        assert!(sb.work_dir().join(".git/rebase-merge").is_dir() || sb.work_dir().join(".git/rebase-apply").is_dir());
        let f = refused(fetch(&sb, &repo.dir, Some("rb"), false, true).await, "in a rebase");
        assert!(f.lines[0].contains("is in a rebase (rebase-merge): finish or abort it there first") || f.lines[0].contains("is in a rebase (or an am) (rebase-apply)"), "{:?}", f.lines);
        sb_git(&sb, &["rebase", "--abort"]);

        // A cherry-pick in progress.
        sb_git(&sb, &["checkout", "-q", "-b", "cp", "side"]);
        assert!(!sb_env(&sb).args(id).args(["cherry-pick", "main"]).output().unwrap().status.success());
        assert!(sb.work_dir().join(".git/CHERRY_PICK_HEAD").exists());
        let f = refused(fetch(&sb, &repo.dir, Some("cp"), false, true).await, "in a cherry-pick");
        assert!(f.lines[0].contains("is in a cherry-pick (CHERRY_PICK_HEAD)"), "{:?}", f.lines);
        sb_git(&sb, &["cherry-pick", "--abort"]);
        sb_git(&sb, &["checkout", "-q", "main"]);
        ok(fetch(&sb, &repo.dir, None, false, true).await, "after the aborts");
        no_leftovers(&sb);
        drop(t);
    }

    #[tokio::test]
    async fn a_merge_with_two_bases_bundles_what_is_lacking_alone() {
        // The local repository has A (main) and B (side); the sandbox merges them.
        let (t, repo) = local_repo(1);
        let a = {
            std::fs::write(repo.dir.join("a"), "a\n").unwrap();
            commit(&repo.dir, "A");
            ok_git(&repo.dir, &["rev-parse", "HEAD"])
        };
        ok_git(&repo.dir, &["branch", "side", "main~1"]);
        let _b = {
            ok_git(&repo.dir, &["checkout", "-q", "side"]);
            std::fs::write(repo.dir.join("b"), "b\n").unwrap();
            commit(&repo.dir, "B");
            let b = ok_git(&repo.dir, &["rev-parse", "HEAD"]);
            ok_git(&repo.dir, &["checkout", "-q", "main"]);
            b
        };
        let sb = LocalSandbox::new().unwrap();
        sandbox_repo(&sb, &repo.dir);
        let out = sb_env(&sb).args(["-c", "user.name=s", "-c", "user.email=s@localhost", "merge", "-q", "--no-edit", "origin/side"]).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let m = sb_git(&sb, &["rev-parse", "HEAD"]);
        let t2 = TempDir::new("second").unwrap();
        let dir2 = t2.path().join("r");
        std::fs::create_dir_all(&dir2).unwrap();
        ok_git(&dir2, &["init", "-q", "-b", "main"]);
        let base = ok_git(&repo.dir, &["rev-parse", "main~1"]);
        let source = repo.dir.to_str().unwrap();
        ok_git(&dir2, &["fetch", "-q", "--no-tags", source, &base]);
        let repo2 = LocalRepo::discover(&dir2).unwrap();
        let (r, seen) = go(&sb, &repo.dir, None, false, false).await;
        let d = ok(Ok(r), "merge");
        assert_eq!(d.commit, m);
        assert_eq!(seen, Some(2), "both bases are named in the bundle");
        assert_eq!(ok_git(&repo.dir, &["rev-list", "--count", "hostside/sw-test-1"]), "4");
        // With the local one behind on one side, that side alone is the base.
        let (r, seen) = go(&sb, &repo2.dir, None, false, false).await;
        ok(Ok(r), "one base");
        assert_eq!(seen, Some(1));
        let _ = a;
        no_leftovers(&sb);
        drop(t);
        drop(t2);
    }

    /// `n` commits on `main` in the sandbox's work directory, through fast-import.
    fn fast_import(sb: &LocalSandbox, n: usize) {
        std::fs::create_dir_all(sb.work_dir()).unwrap();
        let mut s = String::from("blob\nmark :1\ndata 2\nx\n");
        for i in 0..n {
            s.push_str(&format!("commit refs/heads/main\nmark :{}\nauthor a <a@localhost> 1700000000 +0000\ncommitter a <a@localhost> 1700000000 +0000\ndata {}\nc{i}\n", i + 2, format!("c{i}").len()));
            if i > 0 {
                s.push_str(&format!("from :{}\n", i + 1));
            }
            s.push_str("M 100644 :1 f\n");
        }
        let out = Command::new("git").args(["-C"]).arg(sb.work_dir()).args(["init", "-q", "-b", "main"]).env_clear().env("PATH", std::env::var_os("PATH").unwrap()).env("HOME", "/nonexistent").output().unwrap();
        assert!(out.status.success());
        let stream = sb.root().join("stream");
        std::fs::write(&stream, &s).unwrap();
        let out = Command::new("sh").arg("-c").arg(format!("git -C '{}' fast-import < '{}'", sb.work_dir().display(), stream.display())).env_clear().env("PATH", std::env::var_os("PATH").unwrap()).env("HOME", "/nonexistent").output().unwrap();
        assert!(out.status.success(), "{} | {}", String::from_utf8_lossy(&out.stderr), String::from_utf8_lossy(&out.stdout));
    }

    #[tokio::test]
    async fn history_over_ten_thousand_commits_is_refused() {
        let (t, repo) = local_repo(1);
        let sb = LocalSandbox::new().unwrap();
        fast_import(&sb, MAX_HISTORY + 5);
        let f = refused(fetch(&sb, &repo.dir, None, false, false).await, "over");
        assert!(f.lines[0].contains("`main` in sw-test-1 has over 10,000 commits of history"), "{:?}", f.lines);
        assert!(!local::run(&repo.dir, ["rev-parse", "--verify", "-q", "refs/heads/hostside/sw-test-1"]).is_ok());
        no_leftovers(&sb);
        // Exactly 10,000: sent whole (the sandbox is not shallow), and landed.
        let sb2 = LocalSandbox::new().unwrap();
        fast_import(&sb2, MAX_HISTORY);
        let (r, seen) = go(&sb2, &repo.dir, None, false, false).await;
        let d = ok(Ok(r), "exactly");
        assert_eq!(seen, Some(0));
        assert_eq!(ok_git(&repo.dir, &["rev-list", "--count", "hostside/sw-test-1"]), "10000");
        assert_eq!(d.commit, sb_git(&sb2, &["rev-parse", "HEAD"]));
        no_leftovers(&sb2);
        drop(t);
    }

    #[tokio::test]
    async fn a_bundle_over_the_brokers_cap_is_refused_before_it_is_read() {
        let (t, repo) = local_repo(1);
        // 3 MiB of what git cannot shrink (an xorshift's low bytes).
        let mut rnd = vec![0u8; 3 << 20];
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        for b in rnd.iter_mut() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = x as u8;
        }
        let sb = LocalSandbox::new().unwrap();
        sandbox_repo(&sb, &repo.dir);
        std::fs::write(sb.work_dir().join("big.bin"), &rnd).unwrap();
        sb_commit(&sb, "big");
        // The broker's `stream_byte_cap`, under the agent's 64 MiB: the limit is that, and the
        // refusal names it, where it comes from and the way out, before the bundle is read.
        sb.set_stream_cap(Some(1 << 20));
        let f = refused(fetch(&sb, &repo.dir, None, false, false).await, "over the broker's cap");
        assert!(
            f.lines[0].contains("what the sandbox has of `main`'s history packs to 3 MiB, over the 1 MiB one read from a sandbox takes on this broker (its `stream_byte_cap`, `hostside status`; 64 MiB at most): fetch into a repository that has more of this history, or ask for the cap to be raised"),
            "{:?}",
            f.lines
        );
        assert_eq!(f.to_json()["outcome"], "refused");
        assert!(!local::run(&repo.dir, ["rev-parse", "--verify", "-q", "refs/heads/hostside/sw-test-1"]).is_ok(), "no ref is left");
        // The probe, the history, the status, the bundle and the removal of its directory: the
        // bundle itself is never read (a read of it would be the broker's broken transfer).
        assert_eq!(sb.calls(), 5);
        no_leftovers(&sb);
        // A status that names no cap: not known, so not read, with nothing changed here.
        sb.set_stream_cap(None);
        sb.reset_calls();
        let f = refused(fetch(&sb, &repo.dir, None, false, false).await, "no cap in the status");
        assert!(f.lines[0].contains("the broker's status names no `caps.stream_byte_cap`, so the most one read from a sandbox takes is not known: the bundle is not read, and nothing in this repository is changed"), "{:?}", f.lines);
        assert_eq!(sb.calls(), 4, "the probe, the history, the status and the removal: no bundle is made");
        assert!(!local::run(&repo.dir, ["rev-parse", "--verify", "-q", "refs/heads/hostside/sw-test-1"]).is_ok());
        no_leftovers(&sb);
        // The agent's 64 MiB, which `GET_MAX` is: the limit is named as the most one read
        // takes, with the way out that is left.
        assert!(over_cap("main", 70 << 20, GET_MAX).contains("packs to 70 MiB, over the 64 MiB one read from a sandbox takes: fetch into a repository that has more of this history"));
        assert_eq!(GET_MAX, 64 << 20);
        // A byte over a cap rounds to the same size as the cap: the bytes are exact then, so
        // the refusal names a difference (not "16 MiB over the 16 MiB").
        assert!(
            over_cap("main", (16 << 20) + 1, 16 << 20).contains(
                "packs to 16,777,217 bytes, over the 16,777,216 bytes (16 MiB) one read from a sandbox takes on this broker (its `stream_byte_cap`, `hostside status`; 64 MiB at most): fetch into a repository that has more of this history, or ask for the cap to be raised"
            ),
            "{}",
            over_cap("main", (16 << 20) + 1, 16 << 20)
        );
        assert!(over_cap("main", GET_MAX + 1, GET_MAX).contains("packs to 67,108,865 bytes, over the 67,108,864 bytes (64 MiB) one read from a sandbox takes: fetch into a repository"));
        assert!(over_cap("main", 3 << 20, 1 << 20).contains("packs to 3 MiB, over the 1 MiB one read"), "sizes that round apart stay rounded");
        // A broker at or over it: the bundle is fetched, as under the default 16 MiB.
        sb.set_stream_cap(Some(GET_MAX));
        sb.reset_calls();
        ok(fetch(&sb, &repo.dir, None, false, false).await, "at the agent's cap");
        assert_eq!(sb.calls(), 6, "the probe, the history, the status, the bundle, the read and the removal");
        let sb2 = LocalSandbox::new().unwrap();
        sandbox_repo(&sb2, &repo.dir);
        std::fs::write(sb2.work_dir().join("big.bin"), &rnd).unwrap();
        sb_commit(&sb2, "big");
        ok(fetch(&sb2, &repo.dir, Some("main:from-default"), false, false).await, "under the default");
        no_leftovers(&sb);
        drop(t);
    }

    #[tokio::test]
    async fn an_agents_index_lock_does_not_stop_a_fetch() {
        let (t, repo) = local_repo(2);
        let sb = LocalSandbox::new().unwrap();
        sandbox_repo(&sb, &repo.dir);
        sb_commit(&sb, "s1");
        let head = sb_git(&sb, &["rev-parse", "HEAD"]);
        // An agent's `git add` holds the index's lock at that moment.
        std::fs::write(sb.work_dir().join(".git/index.lock"), "").unwrap();
        std::fs::write(sb.work_dir().join("new.txt"), "new\n").unwrap();
        let d = ok(fetch(&sb, &repo.dir, None, false, false).await, "commits, lock held");
        assert_eq!((d.commit.as_str(), d.uncommitted_files), (head.as_str(), 1));
        let d = ok(fetch(&sb, &repo.dir, Some("+main:other"), false, true).await, "snapshot, lock held");
        assert_eq!(d.snapshot_of.as_deref(), Some(head.as_str()));
        assert!(sb.work_dir().join(".git/index.lock").exists(), "the agent's lock is its own");
        assert!(!local::run(&repo.dir, ["cat-file", "-e", &format!("{}:new.txt", d.commit)]).is_err());
        no_leftovers(&sb);
        drop(t);
    }

    #[tokio::test]
    async fn a_git_too_old_in_the_sandbox_is_refused_in_hostsides_words() {
        let (t, repo) = local_repo(1);
        let real = String::from_utf8_lossy(&Command::new("which").arg("git").output().unwrap().stdout).trim().to_string();
        for (version, word) in [("git version 2.31.1", "the sandbox's git 2.31 is too old: hostside git needs 2.32 or later"), ("git version 2.43.0", "the sandbox's git 2.43 is too old"), ("git version 1.9", "the sandbox's git 1.9 is too old: hostside git needs 2.32 or later")] {
            let sb = LocalSandbox::new().unwrap();
            sandbox_repo(&sb, &repo.dir);
            let fake = t.path().join(format!("fake-{version}").replace(' ', "-"));
            std::fs::create_dir_all(&fake).unwrap();
            std::fs::write(fake.join("git"), format!("#!/bin/sh\ncase \"$*\" in *--version*) echo '{version}'; exit 0;; esac\nexec '{real}' \"$@\"\n")).unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(fake.join("git"), std::fs::Permissions::from_mode(0o755)).unwrap();
            sb.set_path(std::ffi::OsString::from(format!("{}:{}", fake.display(), std::env::var("PATH").unwrap())));
            let r = fetch(&sb, &repo.dir, None, false, false).await;
            if version == "git version 2.43.0" {
                // Not too old: the fetch goes through the stand-in.
                ok(r, version);
            } else {
                let f = refused(r, version);
                assert!(f.lines[0].contains(word), "{version}: {:?}", f.lines);
                assert_eq!(sb.calls(), 2, "the probe, and the removal of a directory that was not made");
            }
            sb.remove();
        }
        // No git at all, or one whose version is not read.
        for (script, word) in [("echo 'boom' >&2; exit 1", "has no git hostside can run (boom)"), ("echo 'git version whatever'; exit 0", "has no git hostside can run (git version whatever)")] {
            let sb = LocalSandbox::new().unwrap();
            sandbox_repo(&sb, &repo.dir);
            let fake = t.path().join(format!("fake-{}", script.len()));
            std::fs::create_dir_all(&fake).unwrap();
            std::fs::write(fake.join("git"), format!("#!/bin/sh\n{script}\n")).unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(fake.join("git"), std::fs::Permissions::from_mode(0o755)).unwrap();
            sb.set_path(std::ffi::OsString::from(format!("{}:{}", fake.display(), std::env::var("PATH").unwrap())));
            let f = refused(fetch(&sb, &repo.dir, None, false, false).await, script);
            assert!(f.lines[0].contains(word), "{script}: {:?}", f.lines);
            sb.remove();
        }
        drop(t);
    }

    #[tokio::test]
    async fn push_then_fetch_round_trip() {
        use crate::git::push;
        let (t, repo) = local_repo(30);
        let sb = LocalSandbox::new().unwrap();
        let req = push::Request { name: "sw-test-1", dir: &repo.dir, refspec: None, history: Some(5), force: false };
        assert_eq!(push::run_with(&sb, &req, true, std::future::pending(), std::future::pending()).await.unwrap(), 0);
        assert!(sb.work_dir().join(".git/shallow").is_file());
        sb_commit(&sb, "s1");
        sb_commit(&sb, "s2");
        let head = sb_git(&sb, &["rev-parse", "HEAD"]);
        let (r, seen) = go(&sb, &repo.dir, None, false, false).await;
        let d = ok(Ok(r), "after a push");
        assert_eq!((d.commit.as_str(), d.branch.as_str(), d.new_branch), (head.as_str(), "main", true));
        assert_eq!(seen, Some(1), "the pushed tip alone is the base");
        assert_eq!(ok_git(&repo.dir, &["rev-list", "--count", "hostside/sw-test-1"]), "32");
        assert_eq!(ok_git(&repo.dir, &["rev-parse", "--is-shallow-repository"]), "false");
        assert_eq!(ok_git(&repo.dir, &["log", "--format=%s", "-3", "hostside/sw-test-1"]), "s2\ns1\ncommit 29");
        // Back into the sandbox's branch: a second fetch is up to date; the sandbox's uncommitted
        // work comes too, on the shallow repository.
        std::fs::write(sb.work_dir().join("wip.txt"), "wip\n").unwrap();
        let d = ok(fetch(&sb, &repo.dir, None, false, true).await, "with the work");
        assert_eq!(d.snapshot_of.as_deref(), Some(head.as_str()));
        assert_eq!(ok_git(&repo.dir, &["show", &format!("{}:wip.txt", d.commit)]), "wip");
        // A local repository that shares nothing with the shallow one: refused.
        let (t2, other) = local_repo(1);
        let f = refused(fetch(&sb, &other.dir, None, false, false).await, "nothing in common");
        assert!(f.lines[0].contains("the sandbox's history shares no commit with this repository and is shallow, so it cannot be sent whole"), "{:?}", f.lines);
        no_leftovers(&sb);
        drop(t);
        drop(t2);
    }

    /// A sandbox made by `hostside new --git UP --rev <commit id> --depth N` (HS-125): the
    /// broker's own steps (`hostsided::rules::GitSource::steps`), run by a real git from
    /// `local` at `commit`. HEAD is on the commit, detached; the repository is shallow and
    /// holds no ref.
    fn sandbox_from_commit(sb: &LocalSandbox, local: &Path, commit: &str, depth: u64) {
        std::fs::create_dir_all(sb.work_dir()).unwrap();
        let source = hostsided::rules::GitSource { url: format!("file://{}", local.display()), depth, revision: Some(commit.to_string()) };
        for argv in source.steps(sb.work_dir().to_str().unwrap()) {
            let out = Command::new(&argv[0]).args(&argv[1..]).env_clear().env("PATH", std::env::var_os("PATH").unwrap()).env("HOME", "/nonexistent").env("GIT_CONFIG_NOSYSTEM", "1").output().unwrap();
            assert!(out.status.success(), "{argv:?}: {}", String::from_utf8_lossy(&out.stderr));
        }
    }

    /// HS-125: a sandbox made from a commit id (shallow, no ref, HEAD detached on the commit)
    /// is fetched as any sandbox is: by `HEAD`, into `hostside/<box>`, with the shallow
    /// boundary as the base the local repository has. A sha256 one is refused by name, as any.
    #[tokio::test]
    async fn a_sandbox_made_from_a_commit_id_is_fetched_by_its_detached_head() {
        let (t, repo) = local_repo(5);
        let sb = LocalSandbox::new().unwrap();
        let c3 = ok_git(&repo.dir, &["rev-parse", "main~2"]);
        sandbox_from_commit(&sb, &repo.dir, &c3, 2);
        assert_eq!(sb_git(&sb, &["rev-list", "--count", "HEAD"]), "2");
        // HEAD's commit, under `HEAD`'s name; the shallow boundary (main~3) is the base.
        let d = ok(fetch(&sb, &repo.dir, None, false, false).await, "from a commit id");
        assert_eq!((d.commit.as_str(), d.branch.as_str(), d.old.as_deref(), d.new.as_str()), (c3.as_str(), "HEAD", None, c3.as_str()));
        assert!((d.new_branch, d.forced, d.up_to_date) == (true, false, false), "{d:?}");
        assert_eq!(d.lines("sw-test-1", "hostside/sw-test-1"), ["From sw-test-1", " * [new branch]      HEAD -> hostside/sw-test-1"]);
        assert_eq!(ok_git(&repo.dir, &["rev-parse", "hostside/sw-test-1"]), c3);
        assert_eq!(ok_git(&repo.dir, &["show", "hostside/sw-test-1:f2"]), "content 2");
        assert_eq!(ok_git(&repo.dir, &["rev-parse", "--is-shallow-repository"]), "false");
        // Again: up to date. The sandbox commits on its detached HEAD: a fast-forward.
        let d = ok(fetch(&sb, &repo.dir, None, false, false).await, "again");
        assert!(d.up_to_date && d.branch == "HEAD", "{d:?}");
        sb_commit(&sb, "s1");
        let new = sb_git(&sb, &["rev-parse", "HEAD"]);
        let d = ok(fetch(&sb, &repo.dir, None, false, false).await, "after a commit");
        assert_eq!((d.old.as_deref(), d.new.as_str(), d.branch.as_str()), (Some(c3.as_str()), new.as_str(), "HEAD"));
        assert_eq!(d.lines("sw-test-1", "hostside/sw-test-1"), vec!["From sw-test-1".to_string(), format!("   {}..{}  HEAD -> hostside/sw-test-1", &c3[..7], &new[..7])]);
        assert_eq!(ok_git(&repo.dir, &["show", "hostside/sw-test-1:s1.txt"]), "s1");
        // The working tree of a detached HEAD is HEAD's: `--uncommitted` is for it.
        std::fs::write(sb.work_dir().join("wip.txt"), "wip\n").unwrap();
        let d = ok(fetch(&sb, &repo.dir, None, false, true).await, "with the work");
        assert_eq!((d.uncommitted_files, d.snapshot_of.as_deref()), (1, Some(new.as_str())));
        assert_eq!(ok_git(&repo.dir, &["show", &format!("{}:wip.txt", d.commit)]), "wip");
        // A local repository that shares nothing with the shallow one: refused, as any shallow one is.
        let (t2, other) = local_repo(1);
        let f = refused(fetch(&sb, &other.dir, None, false, false).await, "nothing in common");
        assert!(f.lines[0].contains("the sandbox's history shares no commit with this repository and is shallow, so it cannot be sent whole"), "{:?}", f.lines);
        // Nothing was written in the sandbox: no ref, HEAD where it was, its work tree as it was left.
        assert_eq!(sb_git(&sb, &["for-each-ref"]), "");
        assert_eq!(sb_git(&sb, &["rev-parse", "HEAD"]), new);
        assert!(sb.work_dir().join("wip.txt").is_file());
        no_leftovers(&sb);
        // A sandbox made from a 64-digit id is a sha256 repository: refused by name, as any.
        let t3 = TempDir::new("up").unwrap();
        let up = t3.path().join("up");
        std::fs::create_dir_all(&up).unwrap();
        ok_git(&up, &["init", "-q", "-b", "main", "--object-format=sha256"]);
        std::fs::write(up.join("f0"), "content 0\n").unwrap();
        commit(&up, "one");
        let id = ok_git(&up, &["rev-parse", "HEAD"]);
        assert_eq!(id.len(), 64);
        let sb2 = LocalSandbox::new().unwrap();
        sandbox_from_commit(&sb2, &up, &id, 1);
        assert_eq!(sb_git(&sb2, &["rev-parse", "--show-object-format"]), "sha256");
        let f = refused(fetch(&sb2, &repo.dir, None, false, false).await, "sha256");
        assert!(f.lines[0].contains("sha256"), "{:?}", f.lines);
        sb.remove();
        sb2.remove();
        drop(t);
        drop(t2);
        drop(t3);
    }

    #[tokio::test]
    async fn a_sandbox_sharing_nothing_but_not_shallow_is_sent_whole() {
        let t = TempDir::new("other").unwrap();
        let other = t.path().join("r");
        std::fs::create_dir_all(&other).unwrap();
        ok_git(&other, &["init", "-q", "-b", "main"]);
        std::fs::write(other.join("other.txt"), "other\n").unwrap();
        commit(&other, "a history of its own");
        let (t2, repo) = local_repo(4);
        let sb = LocalSandbox::new().unwrap();
        sandbox_repo(&sb, &repo.dir);
        let (r, seen) = go(&sb, &other, None, false, false).await;
        let d = ok(Ok(r), "whole");
        assert!(d.new_branch && seen == Some(0));
        assert_eq!(ok_git(&other, &["rev-list", "--count", "hostside/sw-test-1"]), "4");
        assert_eq!(ok_git(&other, &["log", "--format=%s", "-1", "hostside/sw-test-1"]), "commit 3");
        drop(t);
        drop(t2);
    }

    #[tokio::test]
    async fn a_signal_stops_it_and_nothing_is_left() {
        let (t, repo) = local_repo(2);
        // After the probe, before the status is read and while the bundle is made: 130 and no ref.
        // The directory is removed for certain when the probe's answer was read (the stop came
        // during the history listing); a signal during the probe itself may leave it, as
        // docs/cli.md says.
        for (calls, clean) in [(1u64, false), (2, true), (3, false), (4, false)] {
            let sb = LocalSandbox::new().unwrap();
            sandbox_repo(&sb, &repo.dir);
            sb_commit(&sb, "s1");
            let sbs = &sb;
            let stop = Box::pin(async move {
                while sbs.calls() < calls {
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
            });
            let code = tokio::time::timeout(std::time::Duration::from_secs(25), run_with(&sb, &Request { name: "sw-test-1", dir: &repo.dir, refspec: None, force: false, uncommitted: false }, true, stop, std::future::pending())).await.expect("interrupted fetch timed out");
            assert_eq!(code.unwrap(), 130, "after {calls} calls");
            assert!(!local::run(&repo.dir, ["rev-parse", "--verify", "-q", "refs/heads/hostside/sw-test-1"]).is_ok(), "no ref after {calls} calls");
            if clean {
                no_leftovers(&sb);
            }
            sb.remove();
        }
        // A signal during the landing: the landing is let to finish, and the exit says what
        // it did (the ref transaction is never cut in two).
        let sb = LocalSandbox::new().unwrap();
        fast_import(&sb, MAX_HISTORY);
        let head = sb_git(&sb, &["rev-parse", "HEAD"]);
        let sbs = &sb;
        let stop = Box::pin(async move {
            while sbs.calls() < 5 {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        });
        let code = tokio::time::timeout(std::time::Duration::from_secs(25), run_with(&sb, &Request { name: "sw-test-1", dir: &repo.dir, refspec: None, force: false, uncommitted: false }, true, stop, std::future::pending())).await.expect("interrupted fetch timed out");
        assert_eq!(code.unwrap(), 130);
        assert_eq!(ok_git(&repo.dir, &["rev-parse", "hostside/sw-test-1"]), head, "the branch was set before the signal was seen");
        no_leftovers(&sb);
        drop(t);
    }

    #[tokio::test]
    async fn second_signal_is_not_polled_again_during_cleanup() {
        let (t, repo) = local_repo(1);
        let sb = LocalSandbox::new().unwrap();
        let mut s = st(&sb, &repo.dir, None, false, false);
        s.in_sandbox = Some(sb.tmp_dir().join("hostside-fetch-test"));
        let mut stop = Box::pin(async {});
        let mut again = Box::pin(async {});
        assert!(s.g_finish(std::future::pending::<()>(), &mut stop, &mut again).await.is_err());
        s.clean_sandbox(&mut again).await;
        assert!(s.again_fired);
        drop(t);
    }

    #[tokio::test]
    async fn calls_not_answered_are_one_and_say_what_may_be_left() {
        let (t, repo) = local_repo(2);
        // The probe: nothing in the sandbox was touched.
        let sb = LocalSandbox::new().unwrap();
        sandbox_repo(&sb, &repo.dir);
        sb_commit(&sb, "s1");
        sb.leave_unanswered(&[1]);
        let f = refused(fetch(&sb, &repo.dir, None, false, false).await, "probe unanswered");
        assert!(f.lines[0].contains("the broker did not answer the read of the sandbox's repository") && f.lines[0].contains("nothing in the sandbox's repository was changed, and a temporary directory of hostside's may be left under"), "{:?}", f.lines);
        // The status: the limit of a read is not known, so nothing more is done; the directory
        // may be left, and the line says where.
        sb.reset_calls();
        sb.leave_unanswered(&[3]);
        let f = refused(fetch(&sb, &repo.dir, None, false, false).await, "status unanswered");
        assert!(f.lines[0].contains("the broker did not answer the read of the broker's status") && f.lines[0].contains("nothing in the sandbox's repository was changed, and a temporary directory of hostside's may be left under"), "{:?}", f.lines);
        assert!(!local::run(&repo.dir, ["rev-parse", "--verify", "-q", "refs/heads/hostside/sw-test-1"]).is_ok());
        // The bundle: the temporary directory may be left, and the fetch says where; the local
        // branch is not made.
        sb.reset_calls();
        sb.leave_unanswered(&[4]);
        let f = refused(fetch(&sb, &repo.dir, None, false, false).await, "bundle unanswered");
        assert!(f.lines[0].contains("the broker did not answer the making of the bundle") && f.lines[0].contains("nothing in the sandbox's repository was changed, and a temporary directory of hostside's may be left under"), "{:?}", f.lines);
        assert!(!local::run(&repo.dir, ["rev-parse", "--verify", "-q", "refs/heads/hostside/sw-test-1"]).is_ok());
        // The directory is removed at the end all the same.
        no_leftovers(&sb);
        drop(t);
    }

    #[tokio::test]
    async fn exact_old_ref_orphan_and_bare_repository() {
        let (_t, repo) = local_repo(1);
        ok_git(&repo.dir, &["branch", "hostside/box-1"]);
        assert_eq!(old_tip(&repo, "hostside").unwrap(), None);
        let sb = LocalSandbox::new().unwrap();
        sandbox_repo(&sb, &repo.dir);
        sb_git(&sb, &["checkout", "--orphan", "wip"]);
        let d = ok(fetch(&sb, &repo.dir, Some("main:from-orphan"), false, false).await, "orphan main");
        assert_eq!(d.commit, sb_git(&sb, &["rev-parse", "main"]));
        for spec in [None, Some("missing")] {
            let f = refused(fetch(&sb, &repo.dir, spec, false, false).await, "unborn");
            assert!(f.lines[0].contains("has no commits"));
            assert!(f.to_json()["forced"].is_null());
        }
        sb_git(&sb, &["config", "core.bare", "true"]);
        let f = refused(fetch(&sb, &repo.dir, Some("main"), false, false).await, "bare");
        assert!(f.lines[0].contains("is a bare repository"), "{:?}", f.lines);
    }

    #[tokio::test]
    async fn sandbox_git_failure_includes_tail() {
        let (t, repo) = local_repo(1);
        let sb = LocalSandbox::new().unwrap();
        sandbox_repo(&sb, &repo.dir);
        let fake = t.path().join("fake");
        std::fs::create_dir_all(&fake).unwrap();
        let real = Command::new("which").arg("git").output().unwrap();
        let real = String::from_utf8_lossy(&real.stdout).trim().to_string();
        std::fs::write(fake.join("git"), format!("#!/bin/sh\ncase \"$*\" in *status*) echo 'bad index' >&2; exit 77;; esac\nexec '{real}' \"$@\"\n")).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(fake.join("git"), std::fs::Permissions::from_mode(0o755)).unwrap();
        sb.set_path(std::ffi::OsString::from(format!("{}:{}", fake.display(), std::env::var("PATH").unwrap())));
        let f = fetch(&sb, &repo.dir, None, false, false).await.unwrap().unwrap_err();
        assert_eq!(f.exit(), 3);
        assert_eq!(f.to_json()["tail"], "bad index");
        sb_commit(&sb, "new-history");
        std::fs::write(fake.join("git"), format!("#!/bin/sh\ncase \"$*\" in *rev-list*) echo 'history broke' >&2; exit 77;; esac\nexec '{real}' \"$@\"\n")).unwrap();
        let f = fetch(&sb, &repo.dir, None, false, false).await.unwrap().unwrap_err();
        assert_eq!(f.exit(), 3);
        assert_eq!(f.to_json()["tail"], "history broke");
    }

    #[tokio::test]
    async fn the_probe_and_the_bases_are_read_right() {
        // The probe's answer.
        let work = Path::new("/work/sandbox");
        let tmp = Path::new("/tmp/hostside-fetch-x");
        let out = "asked \nversion 2.43.0\ngitdir /work/sandbox/.git\nformat sha1\nhead branch refs/heads/main\nsrc 0123456789abcdef0123456789abcdef01234567\ncheckedout yes\ndate 1797209739 +0000\nprogress MERGE_HEAD\nunmerged 2\nshallow none\nobjects /work/sandbox/.git/objects\nindex /work/sandbox/.git/index\ndirty 3\n";
        let f = parse_probe(out, work, "sw-test-1", tmp.to_path_buf()).unwrap().unwrap();
        assert_eq!((f.commit.as_str(), f.src_name.as_str(), f.head_branch.as_deref(), f.checked_out, f.date.as_str()), ("0123456789abcdef0123456789abcdef01234567", "main", Some("main"), true, "1797209739 +0000"));
        assert_eq!((f.dirty, f.unmerged, f.progress.len(), f.index.is_some(), f.shallow.is_none()), (3, 2, 1, true, true));
        assert_eq!(f.snapshot_ok().unwrap_err(), "the sandbox's repository is in a merge (MERGE_HEAD): finish or abort it there first, `hostside run sw-test-1 git -C /work/sandbox status`");
        // A detached HEAD: `HEAD`, and the working tree is its own.
        let detached = "asked \nversion 2.43.0\ngitdir /work/sandbox/.git\nformat sha1\nhead detached 0123456789abcdef0123456789abcdef01234567\nsrc 0123456789abcdef0123456789abcdef01234567\ncheckedout yes\ndate 1797209739 +0000\nunmerged 0\nshallow /work/sandbox/.git/shallow\nobjects /work/sandbox/.git/objects\nindex none\ndirty 0\n";
        let f = parse_probe(detached, work, "sw-test-1", tmp.to_path_buf()).unwrap().unwrap();
        assert_eq!((f.src_name.as_str(), f.head_branch.is_none(), f.checked_out, f.shallow.is_some(), f.index.is_none()), ("HEAD", true, true, true, true));
        assert!(f.snapshot_ok().is_ok());
        // A named branch while HEAD is detached: the working tree is not that branch's.
        let named = detached.replacen("asked \n", "asked topic\n", 1).replace("checkedout yes", "checkedout no");
        let f = parse_probe(&named, work, "sw-test-1", tmp.to_path_buf()).unwrap().unwrap();
        assert_eq!(f.src_name, "topic");
        assert!(f.snapshot_ok().unwrap_err().starts_with("HEAD is detached in sw-test-1's repository, so the working tree is that commit's, not `topic`'s"), "{}", f.snapshot_ok().unwrap_err());
        // The refusals, in hostside's words.
        for (line, word) in [("refuse missing", "no repository at /work/sandbox in sw-test-1"), ("refuse nogit sh: 1: git: not found", "has no git hostside can run (sh: 1: git: not found)"), ("refuse tooyoung 2.31", "too old")] {
            let r = parse_probe(&format!("asked \n{line}\n"), work, "sw-test-1", tmp.to_path_buf()).unwrap();
            assert!(r.unwrap_err().contains(word), "{line}");
        }
        let r = parse_probe("asked \nversion 2.31.1\n", work, "sw-test-1", tmp.to_path_buf()).unwrap();
        assert_eq!(r.unwrap_err(), "the sandbox's git 2.31 is too old: hostside git needs 2.32 or later");
        assert!(parse_probe("asked \nfail status fatal: bad index\n", work, "sw-test-1", tmp.to_path_buf()).unwrap_err().contains("status in the sandbox failed: fatal: bad index"));

        // The bases: commits here with a child not here; all of a merge's.
        let h = History(vec![
            ("m".repeat(40), vec!["a".repeat(40), "b".repeat(40)]),
            ("a".repeat(40), vec!["c".repeat(40)]),
            ("b".repeat(40), vec!["c".repeat(40)]),
            ("c".repeat(40), vec![]),
        ]);
        let has: HashSet<String> = ["a".repeat(40), "c".repeat(40)].into_iter().collect();
        assert_eq!(bases(&h, &has), vec!["a".repeat(40), "c".repeat(40)]);
        let has: HashSet<String> = ["c".repeat(40)].into_iter().collect();
        assert_eq!(bases(&h, &has), vec!["c".repeat(40)]);
        let has: HashSet<String> = ["a".repeat(40), "b".repeat(40), "c".repeat(40)].into_iter().collect();
        assert_eq!(bases(&h, &has), vec!["a".repeat(40), "b".repeat(40)]);
        // The history's lines.
        assert!(parse_history("0123456789abcdef0123456789abcdef01234567\n").is_ok());
        assert!(parse_history("").is_err());
        assert!(parse_history("nope\n").is_err());
        assert_eq!(thousands(10_000), "10,000");
        assert_eq!(thousands(999), "999");
    }
}
