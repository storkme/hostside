//! `hostside git push`: a commit of the local repository into a branch of the sandbox's
//! repository at `/work/sandbox` (SCOPE.md, *Push*).
//!
//! The local checks come first (git's version, the repository, the refspec): nothing is sent
//! while one fails. Then the sandbox's, in the table's order, before anything is uploaded.
//! A first push (no `/work/sandbox`, or an empty one) puts a shallow repository made locally
//! as a tar.gz of `.git` and checks it out there. An update ships a bundle of `<commit> --not
//! <bases>` (the sandbox's ref tips and its shallow commits, those the local repository has)
//! into `/tmp` of the sandbox, fetches it there into a temporary ref, and moves the branch
//! with one `git push . <tmp-ref>:refs/heads/<branch>` under
//! `receive.denyCurrentBranch=updateInstead`: git checks out a checked-out branch itself and
//! refuses, nothing changed, a working tree it would overwrite.
//!
//! Every git run in the sandbox has `core.hooksPath=/dev/null` and takes no optional lock
//! (`--no-optional-locks`), as every local one has no hook (local.rs): a hook on either side
//! never runs, and a read in the sandbox writes nothing. The sandbox's git is asked its
//! version once and refused below 2.32. The exits are docs/cli.md's: 0, 1 (a refusal:
//! hostside's, git's in the sandbox, the broker's), 2 (usage, clap's), 3 (git failed), 4 (a
//! call sent and not answered, once anything may have changed) and 130 (a signal).

use crate::api::{self, Client};
use crate::build::Outcome;
use crate::git::local::{self, LocalRepo};
use crate::git::refspec;
use crate::git::sandbox::{self, ApiSandbox, Error as SError, Exit, Sandbox};
use serde_json::{json, Value};
use crate::git::local::has_commits;
use std::future::Future;
use std::io::Write;
use std::path::{Path, PathBuf};

/// `--history N`: the first push's depth (SCOPE.md): 20 behind the tip by default.
pub const DEFAULT_HISTORY: u32 = 20;
/// The most `--history` takes.
pub const MAX_HISTORY: u32 = 10000;

pub struct Request<'a> {
    /// The sandbox's name.
    pub name: &'a str,
    /// The local repository (`-C PATH`, else the current directory), absolute.
    pub dir: &'a Path,
    pub refspec: Option<&'a str>,
    pub history: Option<u32>,
    pub force: bool,
}

/// A push that ended well: what docs/cli.md's object holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Done {
    pub commit: String,
    /// The sandbox's branch, without `refs/heads/`.
    pub branch: String,
    /// The branch's tip before: `None` when there was none.
    pub old: Option<String>,
    pub new: String,
    pub new_branch: bool,
    pub up_to_date: bool,
    /// Whether the sandbox's `HEAD` is on `branch` after the push.
    pub checked_out: bool,
    /// The first push's `--history`.
    pub shallow_depth: Option<u32>,
    /// The branch the sandbox's `HEAD` is on after the push, when it is on one.
    pub head_branch: Option<String>,
}

impl Done {
    pub fn to_json(&self) -> Value {
        json!({
            "outcome": "done",
            "commit": self.commit, "branch": self.branch, "old": self.old, "new": self.new,
            "new_branch": self.new_branch, "forced": false, "up_to_date": self.up_to_date,
            "uncommitted_files": null, "checked_out": self.checked_out, "shallow_depth": self.shallow_depth,
        })
    }

    /// stderr as git prints a push, then the lines SCOPE.md asks for.
    pub fn lines(&self, box_name: &str, src: &str, work: &Path) -> Vec<String> {
        let mut l = vec![format!("To {box_name}")];
        if self.up_to_date {
            l.push("Everything up-to-date".into());
        } else if self.new_branch {
            l.push(format!(" * [new branch]      {src} -> {}", self.branch));
        } else if let Some(o) = &self.old {
            l.push(format!("   {}..{}  {src} -> {}", short(o), short(&self.new), self.branch));
        }
        if let Some(n) = self.shallow_depth {
            l.push(format!("made a shallow repository in {} with {n} commits of history", work.display()));
        }
        l.push(match &self.head_branch {
            Some(b) => format!("{box_name} has {b} checked out"),
            None => format!("HEAD is detached in {box_name}"),
        });
        l.into_iter().map(|line| hostside_frame::escape_terminal(&line)).collect()
    }
}

/// A push that did not end well: the class of the exit, what was said, and what is known.
#[derive(Debug)]
pub struct Failed {
    pub outcome: Outcome,
    /// Said on stderr, each without the `hostside: ` prefix.
    pub lines: Vec<String>,
    /// The end of git's output when git refused or failed in the sandbox.
    pub tail: Option<String>,
    /// The broker's refusal itself, for the caller to pass on as every command does (never
    /// folded into the object: with `--json` the broker's own answer is what is printed).
    pub broker: Option<api::Error>,
    pub commit: Option<String>,
    pub branch: Option<String>,
    pub old: Option<String>,
    pub uncommitted_files: Option<u64>,
}

impl Default for Failed {
    fn default() -> Failed {
        Failed { outcome: Outcome::Refused, lines: vec![], tail: None, broker: None, commit: None, branch: None, old: None, uncommitted_files: None }
    }
}

impl Failed {
    pub fn exit(&self) -> i32 {
        self.outcome.exit() as i32
    }

    /// One shape: every key of the success, and the failure's own. `error` is always null: a
    /// broker's refusal never comes as this object (it is passed on, as every command does).
    pub fn to_json(&self) -> Value {
        json!({
            "outcome": self.outcome.word(),
            "commit": self.commit, "branch": self.branch, "old": self.old, "new": null,
            "new_branch": null, "forced": false, "up_to_date": null, "uncommitted_files": self.uncommitted_files,
            "checked_out": null, "shallow_depth": null,
            "lines": self.lines, "error": null, "tail": self.tail,
        })
    }
}

/// A signal: the step it came in is dropped where that is safe, and the push ends at 130.
struct Signalled;

/// stderr as the push goes, or nothing (the object says it all) with `--json`.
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

/// The push as it goes: the state the object is made of, and the signal gate.
struct St<'a> {
    sb: &'a dyn Sandbox,
    name: &'a str,
    dir: PathBuf,
    refspec: Option<&'a str>,
    history: Option<u32>,
    force: bool,
    p: Printer,
    stopped: bool,
    /// Set before the first byte that may change the sandbox: an unanswered call is 4 after it.
    may_have_changed: bool,
    /// The sandbox's temporary files, to remove at every end: set right before the first call
    /// that may make them, so a refusal before it cleans nothing.
    in_sandbox: Option<(PathBuf, String)>,
    /// This machine's temporary directory of a local work in progress (the tarball, the
    /// bundle), removed at every end: a second signal drops the work before its own drop.
    local_tmp: Option<PathBuf>,
    /// The second signal came: `again` is spent (polling it again would panic), nothing more
    /// is asked of the sandbox.
    again_fired: bool,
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

    fn look(&self) -> String {
        format!("`hostside run {} git -C {} log -1` shows its HEAD", self.name, self.sb.work_dir().display())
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
    /// signal ends at once): the update is not cut in two.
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
                    _ = &mut *again => {
                        self.again_fired = true;
                        Err(Signalled)
                    }
                    _ = tokio::time::sleep(std::time::Duration::from_secs(600)) => Err(Signalled),
                }
            }
        }
    }

    /// One call to the sandbox, gated and read: the broker's refusal goes back to the caller
    /// (`Failed::broker`); a call not answered is 4 once anything may have changed and 1
    /// before; the rest is 3.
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

    /// As [`St::call`], through [`St::g_finish`]: a call let to finish once a signal came, so
    /// what it makes in the sandbox is whole (an upload is moved into place, not staged).
    async fn call_finish<T, F: Gate, A: Gate>(&mut self, what: &str, fut: impl Future<Output = Result<T, SError>>, stop: &mut F, again: &mut A) -> Result<T, Failed> {
        let r = match self.g_finish(fut, stop, again).await {
            Ok(r) => r,
            Err(Signalled) => return Err(self.interrupted()),
        };
        if self.stopped {
            // A signal came while it ran: it finished, and the push stops here.
            return Err(self.interrupted());
        }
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
                let mut f = std::mem::take(&mut self.f);
                let line = if self.may_have_changed {
                    f.outcome = Outcome::Unknown;
                    format!("the broker did not answer {what}: what the sandbox holds is not known; {}", self.look())
                } else {
                    f.outcome = Outcome::Refused;
                    format!("the broker did not answer {what} ({})", err.one_line())
                };
                self.p.say(&line);
                f.lines.push(line);
                f
            }
            SError::Other(s) => self.fail(s),
        }
    }

    fn interrupted(&mut self) -> Failed {
        let mut f = std::mem::take(&mut self.f);
        f.outcome = Outcome::Interrupted;
        f
    }

    /// Removes the sandbox's temporary files while it can be reached, bounded; a second
    /// signal ends it (and once one came, nothing more is asked).
    async fn clean_sandbox<A: Gate>(&mut self, again: &mut A) {
        if self.again_fired {
            self.in_sandbox = None;
            return;
        }
        let Some((dir, tmpref)) = self.in_sandbox.take() else { return };
        let sb = self.sb;
        let work = sb.work_dir().to_path_buf();
        let fut = async move {
            let env = sandbox::git_env(&work);
            let _ = tokio::time::timeout(std::time::Duration::from_secs(20), sb.run(sandbox::git(&work, &["update-ref", "-d", &tmpref]), env)).await;
            let _ = tokio::time::timeout(std::time::Duration::from_secs(20), sb.run(sandbox::sh("rm -rf \"$1\"\n", &[&dir.to_string_lossy()]), vec![])).await;
        };
        tokio::pin!(fut);
        tokio::select! {
            biased;
            _ = &mut fut => {}
            _ = &mut *again => {}
        }
    }

    /// This machine's temporary directory for a local work in progress, tracked so no end
    /// leaves it; the work itself lets it go when it is done.
    fn local_tmp(&mut self, tmp: &TempDir) {
        self.local_tmp = Some(tmp.path().to_path_buf());
    }

    async fn go<F: Gate, A: Gate>(&mut self, stop: &mut F, again: &mut A) -> Result<Done, Failed> {
        // 1. The local side: git's version, the repository, the refspec, the commit.
        let dir = match std::fs::canonicalize(&self.dir) {
            Ok(d) => d,
            Err(_) => self.dir.clone(),
        };
        let repo = match LocalRepo::discover(&dir) {
            Ok(r) => r,
            Err(e) => return Err(self.refuse(e)),
        };
        let spec = match refspec::parse_push(&repo, self.refspec, self.force) {
            Ok(s) => s,
            Err(e) => return Err(self.refuse(e)),
        };
        let pushed = match refspec::resolve_push(&repo, &spec) {
            Ok(p) => p,
            Err(e) => return Err(self.refuse(e)),
        };
        if let Some(n) = self.history {
            if n > MAX_HISTORY {
                return Err(self.refuse(format!("--history takes 0 to {MAX_HISTORY}, not {n}")));
            }
        }
        self.f.commit = Some(pushed.commit.clone());
        self.f.branch = Some(pushed.branch.clone());
        let work = self.sb.work_dir().to_path_buf();

        // 2. The sandbox: what /work/sandbox is.
        let kind = self.probe_kind(stop).await?;
        let first = match kind.as_str() {
            "missing" | "empty" => true,
            "notdir" => return Err(self.refuse(format!("{} is not a directory", work.display()))),
            "dangling" => return Err(self.refuse(format!("{} is a symbolic link that leads nowhere", work.display()))),
            "unreadable" => return Err(self.refuse(format!("{} cannot be read", work.display()))),
            "gitfile" => return Err(self.refuse(format!("{} is a file, not a directory: a linked worktree's or a submodule's, which hostside does not push into", work.join(".git").display()))),
            "bare" => return Err(self.refuse(format!("{} is a bare repository", work.display()))),
            "norepo" => return Err(self.refuse(format!("{} is not empty and holds no repository", work.display()))),
            "repo" => false,
            other => return Err(self.fail(format!("looking at {} said {other:?}", work.display()))),
        };
        self.sandbox_git_version(stop).await?;
        if first {
            self.first_push(&repo, &pushed, stop, again).await
        } else {
            self.update(&repo, &pushed, stop, again).await
        }
    }

    async fn probe_kind<F: Gate>(&mut self, stop: &mut F) -> Result<String, Failed> {
        let work = self.sb.work_dir().to_path_buf();
        let e = self.call("the read of /work/sandbox", self.sb.run(sandbox::sh(KIND, &[&work.to_string_lossy()]), sandbox::git_env(&work)), stop).await?;
        if e.code != 0 {
            self.f.tail = Some(sandbox::tail(&format!("{}{}", e.stderr, e.stdout)));
            return Err(self.fail(format!("looking at {} ended with {} in the sandbox: {}", work.display(), e.code, sandbox::tail(&e.stderr))));
        }
        Ok(e.stdout.trim().to_string())
    }

    /// The sandbox's git, read once: refused, in hostside's own words, when it is older than
    /// the local one's floor (SCOPE.md v3).
    async fn sandbox_git_version<F: Gate>(&mut self, stop: &mut F) -> Result<(), Failed> {
        let work = self.sb.work_dir().to_path_buf();
        // No `-C`: the work directory may not exist yet.
        let e = self.call("the read of the sandbox's git version", self.sb.run(vec!["git".into(), "--version".into()], sandbox::git_env(&work)), stop).await?;
        if e.code != 0 {
            self.f.tail = Some(sandbox::tail(&format!("{}{}", e.stderr, e.stdout)));
            return Err(self.fail(format!("asking the sandbox's git its version ended with {} there: {}", e.code, sandbox::tail(&e.stderr))));
        }
        match local::parse_version(&e.stdout) {
            Some(v) if v >= local::MIN_GIT => Ok(()),
            Some((a, b)) => Err(self.refuse(format!("the sandbox's git {a}.{b} is too old: hostside git needs {}.{} or later", local::MIN_GIT.0, local::MIN_GIT.1))),
            None => Err(self.refuse(format!("cannot read the sandbox's git's version from {:?}", e.stdout.trim()))),
        }
    }

    /// A first push: the shallow repository made locally, its size against the cap before a
    /// byte, uploaded into the work directory, checked out there.
    async fn first_push<F: Gate, A: Gate>(&mut self, repo: &LocalRepo, pushed: &refspec::Pushed, stop: &mut F, again: &mut A) -> Result<Done, Failed> {
        let depth = self.history.unwrap_or(DEFAULT_HISTORY);
        let cap = self.call("the read of the broker's status", self.sb.upload_cap(), stop).await?;
        let (dir, commit, branch) = (repo.common_dir.clone(), pushed.commit.clone(), pushed.branch.clone());
        let tgz = self.local_work(stop, again, move |tmp| make_shallow_tarball(&dir, &commit, depth, &branch, tmp)).await?;
        if tgz.len() as u64 > cap {
            return Err(self.refuse(format!(
                "the first {} commits of the repository pack to {}, over your upload cap of {}: try a smaller `--history`",
                depth,
                crate::units::fmt_bytes(tgz.len() as u64),
                crate::units::fmt_bytes(cap)
            )));
        }
        let work = self.sb.work_dir().to_path_buf();
        self.may_have_changed = true;
        self.call("the upload of the repository", self.sb.put_tar(&work, tgz), stop).await?;
        self.git_ok("the checkout of the repository", &["reset", "-q", "--hard"], stop).await?;
        let head = self.git_ok("the read of HEAD", &["rev-parse", "--verify", "HEAD"], stop).await?;
        if head.stdout.trim() != pushed.commit {
            return Err(self.fail(format!("the sandbox's HEAD is {}, not {}", head.stdout.trim(), pushed.commit)));
        }
        Ok(Done { commit: pushed.commit.clone(), branch: pushed.branch.clone(), old: None, new: pushed.commit.clone(), new_branch: true, up_to_date: false, checked_out: true, shallow_depth: Some(depth), head_branch: Some(pushed.branch.clone()) })
    }

    /// A local work in a thread (the tarball, the bundle): let to finish once a signal came,
    /// as the sandbox's push is (bounded; a second signal ends at once, and the directory
    /// is removed before the end). `work` makes its file in the directory it is given.
    async fn local_work<F: Gate, A: Gate>(&mut self, stop: &mut F, again: &mut A, work: impl FnOnce(&Path) -> Result<Vec<u8>, String> + Send + 'static) -> Result<Vec<u8>, Failed> {
        let tmp = TempDir::new("push").map_err(|e| self.fail(e))?;
        self.local_tmp(&tmp);
        let tmp = std::sync::Arc::new(tmp);
        let t2 = tmp.clone();
        let r = match self.g_finish(tokio::task::spawn_blocking(move || work(t2.path())), stop, again).await {
            Ok(r) => r,
            Err(Signalled) => return Err(self.interrupted()),
        };
        // Done with: its drop removed it; only a second signal leaves it to the end.
        self.local_tmp = None;
        if self.stopped {
            // A signal came while it ran: it finished, and the push stops here.
            return Err(self.interrupted());
        }
        match r {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => Err(self.fail(e)),
            Err(e) => Err(self.fail(format!("a thread of this program: {e}"))),
        }
    }

    /// An update into the sandbox's existing repository: the table's checks, then the bundle,
    /// its fetch, and the one push that moves the branch.
    async fn update<F: Gate, A: Gate>(&mut self, repo: &LocalRepo, pushed: &refspec::Pushed, stop: &mut F, again: &mut A) -> Result<Done, Failed> {
        let r = self.update_inner(repo, pushed, stop, again).await;
        // The temporary ref and file go at every end, the broker's refusal included.
        self.clean_sandbox(again).await;
        r
    }

    async fn update_inner<F: Gate, A: Gate>(&mut self, repo: &LocalRepo, pushed: &refspec::Pushed, stop: &mut F, again: &mut A) -> Result<Done, Failed> {
        let work = self.sb.work_dir().to_path_buf();
        if self.history.is_some() {
            return Err(self.refuse(format!("--history is for a first push, into an empty {}: the sandbox's repository exists already", work.display())));
        }
        let facts = match self.probe(&pushed.commit, stop).await? {
            Ok(f) => f,
            Err(line) => return Err(self.refuse(line)),
        };
        let dst = pushed.branch.as_str();
        let dst_ref = format!("refs/heads/{dst}");
        if facts.bare {
            return Err(self.refuse(format!("{} is a bare repository", work.display())));
        }
        if facts.format != "sha1" {
            return Err(self.refuse(format!("the sandbox's repository uses {}, not sha1: not supported yet", facts.format)));
        }
        if let Some(m) = facts.progress.first() {
            let named = match m.as_str() {
                "MERGE_HEAD" => "a merge",
                "rebase-merge" => "a rebase",
                "rebase-apply" => "a rebase (or an am)",
                "CHERRY_PICK_HEAD" => "a cherry-pick",
                "REVERT_HEAD" => "a revert",
                _ => "a bisect",
            };
            return Err(self.refuse(format!("the sandbox's repository is in {named} ({m}): end it there first, `hostside run {} git -C {} status`", self.name, work.display())));
        }
        if let Some(tip) = &facts.dst {
            self.f.old = Some(tip.clone());
            let fast_forward = match self.has_locally(repo, tip)? {
                true => self.is_ancestor(repo, tip, &pushed.commit)?,
                false => {
                    return Err(self.refuse(format!("the sandbox's {dst} is at {tip}, a commit the local repository lacks: fetch first (`hostside git fetch {}`)", self.name)));
                }
            };
            if !fast_forward {
                return Err(self.refuse(format!("{} is not a fast-forward of the sandbox's {dst} (its tip {}): fetch first (`hostside git fetch {}`)", short(&pushed.commit), short(tip), self.name)));
            }
        }
        let checked_out = facts.head_branch.as_deref() == Some(dst);
        // After the push: an unborn HEAD naming the branch has it; else what the probe saw.
        let head_branch = facts.head_branch.clone().or_else(|| (facts.unborn && facts.dst.is_none()).then(|| dst.to_string()));
        if let Some(n) = facts.dirty.filter(|_| checked_out) {
            self.f.uncommitted_files = Some(n as u64);
            return Err(self.refuse(format!("{dst} is checked out in {} and {n} tracked file{} changed (staged or not): commit or stash them there first; nothing was changed", work.display(), if n == 1 { "" } else { "s" })));
        }
        if let Some(wt) = facts.worktrees.iter().skip(1).find(|w| w.branch.as_deref() == Some(dst)) {
            return Err(self.refuse(format!("{dst} is checked out in a linked worktree of the sandbox's repository ({}): hostside does not update a linked worktree", wt.path.display())));
        }
        let done = |old: Option<String>, up_to_date: bool| Done {
            commit: pushed.commit.clone(),
            branch: dst.to_string(),
            old: old.clone(),
            new: pushed.commit.clone(),
            new_branch: old.is_none(),
            up_to_date,
            checked_out,
            shallow_depth: None,
            head_branch: head_branch.clone(),
        };
        if facts.dst.as_deref() == Some(pushed.commit.as_str()) {
            return Ok(done(facts.dst.clone(), true));
        }

        // The commit lands in a temporary ref: from what the sandbox has, or from the bundle.
        let tmpref = format!("refs/hostside/push-{}", sandbox::unique());
        let dir = self.sb.tmp_dir().join(format!("hostside-push-{}", sandbox::unique()));
        if facts.has_commit {
            // From here on a call may change the sandbox: one not answered is 4.
            self.may_have_changed = true;
            self.in_sandbox = Some((dir.clone(), tmpref.clone()));
            self.git_ok("the temporary ref", &["update-ref", &tmpref, &pushed.commit], stop).await?;
        } else {
            let bases = self.bases(repo, &facts, stop).await?;
            // A commit the bases cover and the sandbox lacks: the sandbox's shallow history
            // stops between the two, and git would fail on an empty bundle.
            for b in &bases {
                if self.is_ancestor(repo, &pushed.commit, b)? {
                    return Err(self.refuse("the sandbox's history does not reach far enough for this commit: fetch first (`hostside git fetch`), or push a commit it reaches"));
                }
            }
            let (ldir, commit, bases) = (repo.dir.clone(), pushed.commit.clone(), bases.clone());
            let bundle = self.local_work(stop, again, move |tmp| make_bundle(&ldir, &commit, &bases, tmp)).await?;
            let cap = self.call("the read of the broker's status", self.sb.upload_cap(), stop).await?;
            if bundle.len() as u64 > cap {
                return Err(self.refuse(format!(
                    "what the sandbox lacks of the commit's history packs to {}, over your upload cap of {}",
                    crate::units::fmt_bytes(bundle.len() as u64),
                    crate::units::fmt_bytes(cap)
                )));
            }
            let path = dir.join("x.bundle");
            self.may_have_changed = true;
            self.in_sandbox = Some((dir.clone(), tmpref.clone()));
            // Let to finish once a signal came: an upload the agent stages is moved into place.
            self.call_finish("the upload of the bundle", self.sb.put_file(&path, bundle), stop, again).await?;
            let e = self.call("the fetch of the bundle", self.sb.git(&["fetch", "-q", "--no-tags", "--no-write-fetch-head", &path.to_string_lossy(), &format!("HEAD:{tmpref}")]), stop).await?;
            if e.code != 0 {
                if e.code == 1 && e.stderr.contains("prerequisite") {
                    return Err(self.refuse("the sandbox's history does not reach far enough for this commit: fetch first (`hostside git fetch`), or push a commit it reaches"));
                }
                self.f.tail = Some(sandbox::tail(&format!("{}{}", e.stderr, e.stdout)));
                return Err(self.fail(format!("the fetch of the bundle in the sandbox ended with {}: {}", e.code, sandbox::tail(&e.stderr))));
            }
        }
        // The push itself: never cut by a signal (git's own locks and atomicity), and never
        // forced: git's own word on the branch is the refusal.
        let push = self.sb.git(&["push", &format!("--receive-pack={RECEIVE_PACK}"), ".", &format!("{tmpref}:{dst_ref}")]);
        let e = match self.g_finish(push, stop, again).await {
            Ok(r) => r,
            Err(Signalled) => return Err(self.interrupted()),
        };
        let e = match e {
            Ok(e) => e,
            Err(err) => return Err(self.read(err, "the update")),
        };
        if e.code == 0 {
            return Ok(done(facts.dst.clone(), false));
        }
        if e.code == 1 {
            let mut lines: Vec<String> = e.stderr.lines().chain(e.stdout.lines()).map(str::trim).filter(|l| refused_line(l)).map(String::from).collect();
            if lines.is_empty() {
                lines.push(sandbox::tail(&e.stderr));
            }
            self.f.tail = Some(lines.join(" | "));
            let word = if facts.dst.is_some() { format!("the update of {dst}") } else { format!("the making of {dst}") };
            let mut f = self.refuse(format!("the sandbox's git refused {word}:"));
            for l in &lines {
                self.p.say(&hostside_frame::escape_terminal(l));
                f.lines.push(l.clone());
            }
            return Err(f);
        }
        self.f.tail = Some(sandbox::tail(&format!("{}{}", e.stderr, e.stdout)));
        Err(self.fail(format!("the update of {dst} ended with {} in the sandbox: {}", e.code, sandbox::tail(&e.stderr))))
    }

    async fn git_ok<F: Gate>(&mut self, what: &str, args: &[&str], stop: &mut F) -> Result<Exit, Failed> {
        let e = self.call(what, self.sb.git(args), stop).await?;
        if e.code != 0 {
            self.f.tail = Some(sandbox::tail(&format!("{}{}", e.stderr, e.stdout)));
        }
        e.ok_or(what).map_err(|s| self.fail(s.line()))
    }

    fn has_locally(&mut self, repo: &LocalRepo, sha: &str) -> Result<bool, Failed> {
        match local::run(&repo.dir, ["cat-file", "-e", "--", &format!("{sha}^{{commit}}")]) {
            Ok(_) => Ok(true),
            Err(local::GitError { code: Some(128), .. }) => Ok(false),
            Err(e) => Err(self.fail(e.to_string())),
        }
    }

    fn is_ancestor(&mut self, repo: &LocalRepo, a: &str, b: &str) -> Result<bool, Failed> {
        match repo.run(["merge-base", "--is-ancestor", "--", a, b]) {
            Ok(_) => Ok(true),
            Err(local::GitError { code: Some(1), .. }) => Ok(false),
            Err(e) => Err(self.fail(e.to_string())),
        }
    }

    /// The bases of the bundle: the sandbox's ref tips and its shallow commits that the
    /// local repository has (asked in a thread: a long list, and its answers, fill pipes).
    async fn bases<F: Gate>(&mut self, repo: &LocalRepo, facts: &Facts, stop: &mut F) -> Result<Vec<String>, Failed> {
        let mut want: Vec<String> = facts.tips.iter().map(|(sha, _)| sha.clone()).collect();
        want.extend(facts.shallow.iter().cloned());
        want.sort();
        want.dedup();
        let (repo, shas) = (repo.clone(), want.clone());
        let has = match self.g(tokio::task::spawn_blocking(move || has_commits(&repo, &shas)), stop).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => return Err(self.fail(format!("a thread of this program: {e}"))),
            Err(Signalled) => return Err(self.interrupted()),
        };
        let has = has.map_err(|e| self.fail(e))?;
        Ok(want.into_iter().filter(|s| has.contains(s)).collect())
    }

    /// The sandbox repository's facts, or the line of a refusal.
    async fn probe<F: Gate>(&mut self, commit: &str, stop: &mut F) -> Result<Result<Facts, String>, Failed> {
        let work = self.sb.work_dir().to_path_buf();
        let dst = self.f.branch.clone().unwrap_or_default();
        let e = self.call("the read of the sandbox's repository", self.sb.run(sandbox::sh(FACTS, &[&work.to_string_lossy(), &dst, commit]), sandbox::git_env(&work)), stop).await?;
        if e.code != 0 {
            self.f.tail = Some(sandbox::tail(&format!("{}{}", e.stderr, e.stdout)));
            return Err(self.fail(format!("reading the sandbox's repository ended with {} there: {}", e.code, sandbox::tail(&e.stderr))));
        }
        Ok(parse_facts(&e.stdout, &work))
    }
}

fn short(s: &str) -> &str {
    s.get(..7).unwrap_or(s)
}

/// What is kept of `git push .`'s output when it refuses: the rejected refs, git's errors and
/// the receiving side's own reasons (`remote: error: ...`, over a transport that sidebands).
fn refused_line(l: &str) -> bool {
    l.starts_with("! [") || l.starts_with("error:") || l.starts_with("remote: error:")
}

/// `git push .`'s receive-pack: a checked-out branch is updated in the working tree too, and
/// no hook runs on the receiving side (a `-c` outside the `--receive-pack` string does not
/// reach it).
const RECEIVE_PACK: &str = "git -c receive.denyCurrentBranch=updateInstead -c core.hooksPath=/dev/null receive-pack";

/// What `/work/sandbox` is: missing, empty, notdir, dangling, unreadable, gitfile, bare,
/// norepo, repo. Its one git call runs with the environment of every git run there (run with
/// [`sandbox::git_env`]): a repository above the work directory is never taken for its own.
const KIND: &str = r#"d=$1
if [ -L "$d" ] && [ ! -e "$d" ]; then echo dangling; exit 0; fi
if [ ! -e "$d" ]; then echo missing; exit 0; fi
if [ ! -d "$d" ]; then echo notdir; exit 0; fi
if ! list=$(ls -A "$d" 2>/dev/null); then echo unreadable; exit 0; fi
if [ -z "$list" ]; then echo empty; exit 0; fi
if [ -f "$d/.git" ]; then echo gitfile; exit 0; fi
if [ ! -d "$d/.git" ]; then
  if [ "$(git --no-optional-locks -c core.hooksPath=/dev/null -C "$d" rev-parse --is-bare-repository 2>/dev/null)" = true ]; then echo bare; else echo norepo; fi
  exit 0
fi
echo repo
"#;

/// The sandbox repository's facts, one `key value...` a line; sections between `x-begin`
/// and `x-end`. A `.git` that is no repository prints `invalid <git's words>`. Every git run
/// is a read that takes no lock (`--no-optional-locks`: `status` writes no index).
const FACTS: &str = r#"d=$1; b=$2; c=$3
g() { git --no-optional-locks -c core.hooksPath=/dev/null -C "$d" "$@"; }
if ! gd=$(g rev-parse --absolute-git-dir 2>&1); then echo "invalid $(printf '%s' "$gd" | tr '\n' ' ')"; exit 0; fi
echo "gitdir $gd"
if [ "$(g rev-parse --is-bare-repository)" = true ]; then echo bare; else echo notbare; fi
echo "format $(g rev-parse --show-object-format)"
if h=$(g symbolic-ref -q HEAD 2>/dev/null); then echo "head branch $h"
elif h=$(g rev-parse --verify -q HEAD 2>/dev/null); then echo "head detached $h"
else echo "head none"; fi
for f in MERGE_HEAD rebase-merge rebase-apply CHERRY_PICK_HEAD REVERT_HEAD BISECT_LOG; do
  p=$(g rev-parse --path-format=absolute --git-path "$f") && [ -e "$p" ] && echo "progress $f"
done
echo refs-begin
g for-each-ref --format='%(objectname) %(refname)' || exit $?
echo refs-end
s=$(g rev-parse --path-format=absolute --git-path shallow)
if [ -f "$s" ]; then while read -r l; do [ -n "$l" ] && echo "shallow $l"; done < "$s"; fi
if t=$(g rev-parse --verify -q "refs/heads/$b" 2>/dev/null); then echo "dst $t"; else echo "dst none"; fi
echo worktrees-begin
g worktree list --porcelain || exit $?
echo worktrees-end
# Tracked files changed, staged or not, on any HEAD (an unborn one's staged files count).
if st=$(g status --porcelain --untracked-files=no 2>/dev/null); then
  n=$(printf '%s' "$st" | grep -c '^')
  if [ "$n" -gt 0 ]; then echo "dirty yes $n"; else echo "dirty no"; fi
else echo "dirty-error"; exit 1; fi
if g cat-file -e "$c^{commit}" 2>/dev/null; then echo "has yes"; else echo "has no"; fi
"#;

#[derive(Debug, Default, Clone)]
struct Facts {
    bare: bool,
    format: String,
    /// The branch HEAD is on, without `refs/heads/`.
    head_branch: Option<String>,
    /// `HEAD` names a branch that has no commit yet.
    unborn: bool,
    progress: Vec<String>,
    /// Every ref: its commit and its name.
    tips: Vec<(String, String)>,
    shallow: Vec<String>,
    /// The tip of `refs/heads/<dst>`.
    dst: Option<String>,
    worktrees: Vec<Worktree>,
    /// `Some(n)` when `n` tracked files are changed (staged or not).
    dirty: Option<usize>,
    has_commit: bool,
}
#[derive(Debug, Clone)]
struct Worktree {
    path: PathBuf,
    branch: Option<String>,
}

/// Reads the facts. The sentinels are whole lines, and only where they belong: a ref named
/// `...-end` or a worktree under a path so ending is a fact like any other, not the end of
/// its section (a linked worktree's branch is what the I4 check is made of).
fn parse_facts(out: &str, work: &Path) -> Result<Facts, String> {
    let mut f = Facts::default();
    let mut section = String::new();
    let mut wt: Option<Worktree> = None;
    for line in out.lines() {
        if section.is_empty() {
            if line == "refs-begin" {
                section = "refs".into();
                continue;
            }
            if line == "worktrees-begin" {
                section = "worktrees".into();
                continue;
            }
        } else if line == format!("{section}-end") {
            if let Some(w) = wt.take() {
                f.worktrees.push(w);
            }
            section.clear();
            continue;
        }
        if section == "refs" {
            if let Some((sha, name)) = line.split_once(' ') {
                if !super::fetch::valid_oid(sha) { return Err("invalid object ID in sandbox refs".into()); }
                f.tips.push((sha.to_string(), name.to_string()));
            }
            continue;
        }
        if section == "worktrees" {
            if line.trim().is_empty() {
                if let Some(w) = wt.take() {
                    f.worktrees.push(w);
                }
            } else if let Some(p) = line.strip_prefix("worktree ") {
                if let Some(w) = wt.take() {
                    f.worktrees.push(w);
                }
                wt = Some(Worktree { path: PathBuf::from(p), branch: None });
            } else if let Some(b) = line.strip_prefix("branch refs/heads/") {
                if let Some(w) = wt.as_mut() {
                    w.branch = Some(b.to_string());
                }
            }
            continue;
        }
        let (k, v) = line.split_once(' ').map(|(a, b)| (a, b.trim())).unwrap_or((line, ""));
        match k {
            "invalid" => return Err(format!("{} is no repository: {}", work.join(".git").display(), v)),
            "bare" => f.bare = true,
            "format" => {
                if v != "sha1" { return Err(format!("the sandbox's repository uses {v}, not sha1: not supported yet")); }
                f.format = v.to_string();
            }
            "head" => {
                if let Some(b) = v.strip_prefix("branch refs/heads/") {
                    f.head_branch = Some(b.to_string());
                } else if v == "none" {
                    f.unborn = true;
                }
            }
            "progress" => f.progress.push(v.to_string()),
            "shallow" => {
                if !super::fetch::valid_oid(v) { return Err("invalid shallow object ID from sandbox".into()); }
                f.shallow.push(v.to_string());
            }
            "dst" => {
                if v != "none" && !super::fetch::valid_oid(v) { return Err("invalid destination object ID from sandbox".into()); }
                f.dst = (v != "none").then(|| v.to_string());
            }
            "dirty" => f.dirty = match v.split_once(' ') {
                Some(("yes", n)) => n.parse().ok(),
                _ => None,
            },
            "has" => f.has_commit = v == "yes",
            _ => {}
        }
    }
    if f.format.is_empty() {
        return Err("the sandbox's repository did not say its object format".into());
    }
    if !section.is_empty() {
        return Err(format!("the sandbox's repository's {section} were not listed whole"));
    }
    Ok(f)
}

/// A temporary directory of this machine, removed when dropped.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(what: &str) -> Result<TempDir, String> {
        use std::io::Read;
        let mut random = std::fs::File::open("/dev/urandom").map_err(|e| e.to_string())?;
        Self::new_with(what, || {
            let mut bytes = [0u8; 16];
            random.read_exact(&mut bytes)?;
            Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
        })
    }

    fn new_with(what: &str, mut suffix: impl FnMut() -> std::io::Result<String>) -> Result<TempDir, String> {
        use std::os::unix::fs::DirBuilderExt;
        for _ in 0..128 {
            let p = std::env::temp_dir().join(format!("hostside-{what}-{}", suffix().map_err(|e| e.to_string())?));
            match std::fs::DirBuilder::new().mode(0o700).create(&p) {
                Ok(()) => return Ok(TempDir(p)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("{}: {e}", p.display())),
            }
        }
        Err("cannot create a unique temporary directory".into())
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run_git(dir: &Path, args: &[&str]) -> Result<String, String> {
    local::run(dir, args).map_err(|e| e.to_string())
}

/// The first push's repository: a shallow fetch of `depth + 1` commits of `commit`, `HEAD` on
/// `branch`, `core.bare false`, as a tar.gz of `.git` (the shape foreman's `repo_tarball`
/// made). `repo` is the repository's common directory (`.git`, or the bare one): `-C` may have
/// named a subdirectory or a linked worktree. `tmp` holds it while it is made.
fn make_shallow_tarball(repo: &Path, commit: &str, depth: u32, branch: &str, tmp: &Path) -> Result<Vec<u8>, String> {
    let g = tmp.join("repo.git");
    run_git(tmp, &["init", "-q", "--bare", "--template=", &g.to_string_lossy()])?;
    run_git(
        &g,
        &[
            "fetch",
            "-q",
            "--no-tags",
            "--no-write-fetch-head",
            &format!("--depth={}", depth + 1),
            "--upload-pack=git -c uploadpack.allowAnySHA1InWant=true upload-pack",
            &repo.to_string_lossy(),
            commit,
        ],
    )?;
    run_git(&g, &["update-ref", &format!("refs/heads/{branch}"), commit])?;
    run_git(&g, &["symbolic-ref", "HEAD", &format!("refs/heads/{branch}")])?;
    run_git(&g, &["config", "core.bare", "false"])?;
    sandbox::tar_gz(&g, ".git").map_err(|e| format!("{}: {e}", g.display()))
}

/// A bundle of `commit` and what the sandbox lacks of its history: `<commit> --not <bases>`
/// made in a temporary bare repository whose `HEAD` is the commit and whose objects are the
/// local repository's (alternates), so nothing is copied but the pack.
fn make_bundle(repo_dir: &Path, commit: &str, bases: &[String], tmp: &Path) -> Result<Vec<u8>, String> {
    let objects = local::run(repo_dir, ["rev-parse", "--path-format=absolute", "--git-path", "objects"]).map_err(|e| e.to_string())?;
    let g = tmp.join("repo.git");
    run_git(tmp, &["init", "-q", "--bare", "--template=", &g.to_string_lossy()])?;
    std::fs::create_dir_all(g.join("objects/info")).map_err(|e| e.to_string())?;
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600)
        .open(g.join("objects/info/alternates")).and_then(|mut f| writeln!(f, "{}", objects.trim())).map_err(|e| e.to_string())?;
    run_git(&g, &["update-ref", "--no-deref", "HEAD", commit])?;
    let out = tmp.join("x.bundle");
    let file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&out).map_err(|e| e.to_string())?;
    let mut args: Vec<String> = vec!["bundle".into(), "create".into(), "-q".into(), "-".into(), "HEAD".into()];
    args.extend(bases.iter().map(|b| format!("^{b}")));
    let result = local::git(&g).args(&args).stdout(std::process::Stdio::from(file)).stderr(std::process::Stdio::piped()).output().map_err(|e| e.to_string())?;
    if !result.status.success() {
        return Err(format!("git bundle create failed: {}", String::from_utf8_lossy(&result.stderr)));
    }
    std::fs::read(&out).map_err(|e| format!("{}: {e}", out.display()))
}

/// Which of `shas` the local repository has, as commits. The list goes in from a thread
/// while the answers are read here (a few thousand of either fill a pipe); nothing is asked
/// of an empty list.
/// The object on stdout, as `main` prints the broker's answers with `--json`.
fn raw(bytes: &[u8]) {
    let mut o = std::io::stdout();
    let _ = o.write_all(bytes);
    let _ = o.write_all(b"\n");
    let _ = o.flush();
}

/// One push, as `main` runs it: the exits of docs/cli.md's *Both commands*, stderr as git's
/// and the lines SCOPE.md asks for, or the one object on stdout with `--json`. The broker's
/// refusal is `Err`, to pass on as every command does.
pub async fn run<F: Gate + Send, A: Gate + Send>(c: &Client, req: &Request<'_>, json_out: bool, stop: F, again: A) -> Result<i32, api::Error> {
    let api = ApiSandbox::new(c.clone(), req.name);
    run_with(&api, req, json_out, stop, again).await
}

/// Push for `up`, keeping all success facts on one line: the exit, and the object [`run`] prints
/// with `--json`. Nothing is printed on stdout.
#[doc(hidden)] // The binary's internal entry point, not a supported client-library API.
pub async fn run_up<F: Gate + Send, A: Gate + Send>(c: &Client, req: &Request<'_>, stop: F, again: A) -> Result<(i32, Value), api::Error> {
    let api = ApiSandbox::new(c.clone(), req.name);
    run_with_mode(&api, req, false, stop, again, true).await
}

/// As [`run`], over any sandbox (the tests').
pub async fn run_with<F: Gate, A: Gate>(sb: &dyn Sandbox, req: &Request<'_>, json_out: bool, stop: F, again: A) -> Result<i32, api::Error> {
    let (code, object) = run_with_mode(sb, req, json_out, stop, again, false).await?;
    if json_out {
        raw(object.to_string().as_bytes());
    }
    Ok(code)
}

async fn run_with_mode<F: Gate, A: Gate>(sb: &dyn Sandbox, req: &Request<'_>, json_out: bool, mut stop: F, mut again: A, compact: bool) -> Result<(i32, Value), api::Error> {
    let mut st = St {
        sb,
        name: req.name,
        dir: req.dir.to_path_buf(),
        refspec: req.refspec,
        history: req.history,
        force: req.force,
        p: Printer { json: json_out },
        stopped: false,
        may_have_changed: false,
        in_sandbox: None,
        local_tmp: None,
        again_fired: false,
        f: Failed::default(),
    };
    let r = st.go(&mut stop, &mut again).await;
    st.clean_sandbox(&mut again).await;
    // A local work a second signal cut short: its directory goes before the exit does.
    if let Some(p) = st.local_tmp.take() {
        let _ = std::fs::remove_dir_all(p);
    }
    let src = match (&r, req.refspec) {
        (Ok(d), None | Some("HEAD")) => d.branch.clone(),
        (_, Some(s)) => s.split(':').next().unwrap_or(s).to_string(),
        _ => String::new(),
    };
    match r {
        Ok(d) => {
            if !json_out {
                let lines = d.lines(st.name, &src, sb.work_dir());
                if compact {
                    st.p.plain(&lines.join(" · "));
                } else {
                    for l in lines { st.p.plain(&l); }
                }
            }
            Ok((0, d.to_json()))
        }
        Err(mut f) => {
            if let Some(e) = f.broker.take() {
                return Err(e);
            }
            if f.outcome == Outcome::Interrupted {
                note_interrupt(&mut f, &mut st.p);
            }
            Ok((f.exit(), f.to_json()))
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
    /// Every object id taken from the facts.
    pub fn facts(out: &str) -> Result<Vec<String>, String> {
        let f = super::parse_facts(out, std::path::Path::new("/work/sandbox"))?;
        Ok(f.tips.into_iter().map(|(sha, _)| sha).chain(f.shallow).chain(f.dst).collect())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn raw_guest_json_tail_and_format_refusal() {
        let raw = "bad\x1b[31m\u{2066}";
        let message = parse_facts(&format!("format {raw}\n"), Path::new("/w")).unwrap_err();
        let failed = Failed { tail: Some(sandbox::tail(raw)), lines: vec![message], ..Failed::default() };
        let json = failed.to_json();
        assert_eq!(json["tail"], raw);
        assert!(json["lines"][0].as_str().unwrap().contains(raw));
        let encoded = json.to_string();
        assert!(encoded.contains("\\u001b"), "{encoded}");
        assert!(!encoded.contains("\\\\x1B"), "{encoded}");
    }

    #[test]
    fn private_temp_directory_retries_collisions() {
        use std::os::unix::fs::PermissionsExt;
        let label = format!("collision-{}", sandbox::unique());
        let existing = std::env::temp_dir().join(format!("hostside-{label}-first"));
        std::fs::create_dir(&existing).unwrap();
        // Removed when the test ends, a failing one too.
        struct Remove(PathBuf);
        impl Drop for Remove {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir(&self.0);
            }
        }
        let _existing = Remove(existing.clone());
        let mut attempts = 0;
        let dir = TempDir::new_with(&label, || { attempts += 1; Ok(if attempts == 1 { "first" } else { "second" }.into()) }).unwrap();
        assert_eq!(attempts, 2);
        assert_eq!(std::fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777, 0o700);
        assert!(existing.is_dir());
    }

    #[test]
    fn facts_reject_invalid_object_ids() {
        for bad in ["HEAD~1", "--option", "abcd", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"] {
            assert!(parse_facts(&format!("format sha1\ndst {bad}\n"), Path::new("/w")).is_err());
            assert!(parse_facts(&format!("format sha1\nshallow {bad}\n"), Path::new("/w")).is_err());
            assert!(parse_facts(&format!("format sha1\nrefs-begin\n{bad} refs/heads/a\nrefs-end\n"), Path::new("/w")).is_err());
        }
    }

    #[test]
    fn push_branch_is_escaped_for_terminal() {
        let d = Done { commit: "a".repeat(40), branch: "main".into(), old: None, new: "a".repeat(40), new_branch: true, up_to_date: false, checked_out: false, shallow_depth: None, head_branch: Some("x\x1b]0;bad\u{202e}".into()) };
        let line = d.lines("box", "main", Path::new("/w")).pop().unwrap();
        assert!(line.contains("\\x1B]0;bad\\u{202e}"));
    }

    #[test]
    fn interrupt_line_is_in_json() {
        let mut f = Failed::default();
        note_interrupt(&mut f, &mut Printer { json: true });
        assert!(f.to_json()["lines"][0].as_str().unwrap().starts_with("interrupted;"));
    }

    use super::*;
    use crate::git::sandbox::LocalSandbox;
    use std::process::Command;

    fn ok(dir: &Path, args: &[&str]) -> String {
        let mut all: Vec<&str> = vec!["-c", "user.name=t", "-c", "user.email=t@localhost"];
        all.extend(args);
        local::run(dir, &all).unwrap_or_else(|e| panic!("git {}: {e}", args.join(" ")))
    }

    fn commit(dir: &Path, msg: &str) {
        ok(dir, &["add", "."]);
        ok(dir, &["-c", "user.name=t", "-c", "user.email=t@localhost", "commit", "-q", "-m", msg]);
    }

    /// A repository of `n` commits on `main`, the commit `i` adding `f{i}`.
    fn local_repo(n: usize) -> (TempDir, LocalRepo) {
        let t = TempDir::new("local").unwrap();
        let dir = t.path().join("r");
        std::fs::create_dir_all(&dir).unwrap();
        ok(&dir, &["init", "-q", "-b", "main"]);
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

    /// The sandbox's git, with the environment a push gives it.
    fn sb_git(sb: &LocalSandbox, args: &[&str]) -> String {
        let out = sb_env(sb).args(args).output().unwrap();
        assert!(out.status.success(), "git {} in the sandbox: {}", args.join(" "), String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// A commit made in the sandbox, as its user would.
    fn sb_commit(sb: &LocalSandbox, msg: &str) {
        sb_git(sb, &["add", "-A"]);
        let out = sb_env(sb).args(["-c", "user.name=s", "-c", "user.email=s@localhost", "commit", "-q", "-m", msg]).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    }

    /// What the sandbox's temporary directories hold: nothing, at every end.
    fn no_leftovers(sb: &LocalSandbox) {
        let refs = sb_git(sb, &["for-each-ref", "--format=%(refname)", "refs/hostside/"]);
        assert!(refs.trim().is_empty(), "a temporary ref is left: {refs}");
        let left: Vec<String> = std::fs::read_dir(sb.tmp_dir()).unwrap().filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("hostside-push-")).collect();
        assert!(left.is_empty(), "temporary files are left: {left:?}");
    }

    async fn push<'a>(sb: &LocalSandbox, repo: &'a LocalRepo, refspec: Option<&'a str>, history: Option<u32>) -> Result<Done, Failed> {
        let req = Request { name: "sw-test-1", dir: &repo.dir, refspec, history, force: false };
        let mut st = St { sb, name: req.name, dir: repo.dir.clone(), refspec, history, force: false, p: Printer { json: true }, stopped: false, may_have_changed: false, in_sandbox: None, local_tmp: None, again_fired: false, f: Failed::default() };
        st.go(&mut std::future::pending(), &mut std::future::pending()).await
    }

    async fn first(sb: &LocalSandbox, repo: &LocalRepo) -> Done {
        push(sb, repo, None, None).await.unwrap_or_else(|f| panic!("first push: {:?} {:?}", f.lines, f.tail))
    }

    #[tokio::test]
    async fn a_first_push_makes_a_shallow_repository_and_checks_it_out() {
        let (t, repo) = local_repo(30);
        let sb = LocalSandbox::new().unwrap();
        // No /work/sandbox at all.
        let d = push(&sb, &repo, None, None).await.unwrap();
        assert_eq!((d.shallow_depth, d.new_branch, d.checked_out, d.old.as_deref()), (Some(20), true, true, None));
        assert_eq!(d.branch, "main");
        assert_eq!(sb_git(&sb, &["rev-parse", "HEAD"]).trim(), repo.run(["rev-parse", "main"]).unwrap().trim());
        assert_eq!(sb_git(&sb, &["rev-list", "--count", "HEAD"]).trim(), "21");
        assert!(sb.work_dir().join(".git/shallow").is_file());
        assert_eq!(sb_git(&sb, &["config", "core.bare"]).trim(), "false");
        assert_eq!(std::fs::read_to_string(sb.work_dir().join("f29")).unwrap(), "content 29\n");
        assert_eq!(d.lines("sw-test-1", "main", sb.work_dir()), ["To sw-test-1", " * [new branch]      main -> main", &format!("made a shallow repository in {} with 20 commits of history", sb.work_dir().display()), "sw-test-1 has main checked out"]);
        // Again: up to date.
        let d = push(&sb, &repo, None, None).await.unwrap();
        assert!(d.up_to_date && !d.new_branch && d.old.as_deref() == Some(d.new.as_str()));
        assert_eq!(d.to_json()["shallow_depth"], Value::Null);
        assert_eq!(d.to_json()["up_to_date"], json!(true));
        // An empty directory is a first push too; --history 0 is the commit alone.
        let sb2 = LocalSandbox::new().unwrap();
        std::fs::create_dir_all(sb2.work_dir()).unwrap();
        let d = push(&sb2, &repo, Some("HEAD"), Some(0)).await.unwrap();
        assert_eq!(d.shallow_depth, Some(0));
        assert_eq!(sb_git(&sb2, &["rev-list", "--count", "HEAD"]).trim(), "1");
        sb.remove();
        sb2.remove();
        drop(t);
    }

    #[tokio::test]
    async fn what_is_not_a_repository_is_refused_by_name() {
        let (t, repo) = local_repo(2);
        for (make, word) in [(0u8, "is not empty and holds no repository"), (1, "is not a directory"), (2, "a file, not a directory"), (3, "is a bare repository"), (4, "is a symbolic link that leads nowhere")] {
            let sb = LocalSandbox::new().unwrap();
            let w = sb.work_dir().to_path_buf();
            match make {
                0 => {
                    std::fs::create_dir_all(&w).unwrap();
                    std::fs::write(w.join("readme.txt"), "x").unwrap();
                }
                1 => std::fs::write(&w, "a file").unwrap(),
                2 => {
                    std::fs::create_dir_all(&w).unwrap();
                    std::fs::write(w.join(".git"), "gitdir: /elsewhere").unwrap();
                }
                3 => {
                    Command::new("git").args(["init", "-q", "--bare"]).arg(&w).output().unwrap();
                }
                _ => std::os::unix::fs::symlink("/nowhere-at-all", &w).unwrap(),
            }
            let f = push(&sb, &repo, None, None).await.expect_err("refused");
            assert_eq!(f.exit(), 1, "{word}: {:?}", f.lines);
            assert!(f.lines[0].contains(word), "{word}: {:?}", f.lines);
            assert_eq!(sb.uploads(), 0, "nothing was uploaded");
            sb.remove();
        }
        // SHA-256, and a .git that is no repository (git's own words).
        let sb = LocalSandbox::new().unwrap();
        Command::new("git").args(["init", "-q", "--object-format=sha256"]).arg(sb.work_dir()).output().unwrap();
        let f = push(&sb, &repo, None, None).await.err().unwrap();
        assert!(f.lines[0].contains("sha256"), "{:?}", f.lines);
        sb.remove();
        let sb = LocalSandbox::new().unwrap();
        std::fs::create_dir_all(sb.work_dir().join(".git")).unwrap();
        let f = push(&sb, &repo, None, None).await.err().unwrap();
        assert_eq!(f.exit(), 1, "{:?}", f.lines);
        assert!(f.lines[0].contains("is no repository: ") && f.lines[0].contains("not a git repository"), "{:?}", f.lines);
        sb.remove();
        drop(t);
    }

    #[tokio::test]
    async fn history_on_an_existing_repository_is_refused() {
        let (t, repo) = local_repo(3);
        let sb = LocalSandbox::new().unwrap();
        first(&sb, &repo).await;
        let f = push(&sb, &repo, None, Some(5)).await.err().unwrap();
        assert_eq!(f.exit(), 1);
        assert!(f.lines[0].contains("--history is for a first push"), "{:?}", f.lines);
        sb.remove();
        drop(t);
    }

    #[tokio::test]
    async fn a_repository_in_a_merge_or_a_rebase_is_refused_by_name() {
        let (t, repo) = local_repo(3);
        let sb = LocalSandbox::new().unwrap();
        first(&sb, &repo).await;
        // In the sandbox: a conflicting branch, merged into the checked-out main.
        sb_git(&sb, &["checkout", "-q", "-b", "other", "main~1"]);
        std::fs::write(sb.work_dir().join("f2"), "other\n").unwrap();
        sb_commit(&sb, "other");
        sb_git(&sb, &["checkout", "-q", "main"]);
        let m = sb_env(&sb).args(["-c", "user.name=s", "-c", "user.email=s@localhost", "merge", "--no-commit", "other"]).output().unwrap();
        assert!(sb.work_dir().join(".git/MERGE_HEAD").exists(), "{} {}", String::from_utf8_lossy(&m.stdout), String::from_utf8_lossy(&m.stderr));
        let before = sb_git(&sb, &["rev-parse", "main"]).trim().to_string();
        std::fs::write(repo.dir.join("f0"), "changed\n").unwrap();
        commit(&repo.dir, "after");
        let f = push(&sb, &repo, None, None).await.err().unwrap();
        assert_eq!(f.exit(), 1);
        assert!(f.lines[0].contains("in a merge (MERGE_HEAD)"), "{:?}", f.lines);
        assert_eq!(sb_git(&sb, &["rev-parse", "main"]).trim(), before);
        // End the merge; a rebase in progress is refused too.
        sb_git(&sb, &["merge", "--abort"]);
        sb_git(&sb, &["checkout", "-q", "-b", "rebbing", "main"]);
        std::fs::write(sb.work_dir().join("f0"), "rebbing\n").unwrap();
        sb_commit(&sb, "rebbing");
        sb_git(&sb, &["checkout", "-q", "main"]);
        std::fs::write(sb.work_dir().join("f0"), "main's own\n").unwrap();
        sb_commit(&sb, "main too");
        sb_git(&sb, &["checkout", "-q", "rebbing"]);
        assert!(!sb_env(&sb).args(["rebase", "main"]).output().unwrap().status.success());
        assert!(sb.work_dir().join(".git/rebase-merge").is_dir());
        let f = push(&sb, &repo, Some("main:rebbing"), None).await.err().unwrap();
        assert!(f.lines[0].contains("in a rebase (rebase-merge)"), "{:?}", f.lines);
        sb.remove();
        drop(t);
    }

    #[tokio::test]
    async fn a_dirty_checked_out_branch_is_refused_and_nothing_changes() {
        let (t, repo) = local_repo(3);
        let sb = LocalSandbox::new().unwrap();
        first(&sb, &repo).await;
        // Unstaged.
        std::fs::write(sb.work_dir().join("f0"), "edited in the sandbox\n").unwrap();
        let tip = sb_git(&sb, &["rev-parse", "main"]).trim().to_string();
        std::fs::write(repo.dir.join("f1"), "local\n").unwrap();
        commit(&repo.dir, "local");
        let f = push(&sb, &repo, None, None).await.err().unwrap();
        assert_eq!(f.exit(), 1);
        assert!(f.lines[0].contains("main is checked out in") && f.lines[0].contains("1 tracked file changed"), "{:?}", f.lines);
        assert_eq!(f.uncommitted_files, Some(1));
        assert_eq!(f.to_json()["uncommitted_files"], json!(1));
        assert_eq!(sb_git(&sb, &["rev-parse", "main"]).trim(), tip);
        assert_eq!(std::fs::read_to_string(sb.work_dir().join("f0")).unwrap(), "edited in the sandbox\n");
        assert_eq!(std::fs::read_to_string(sb.work_dir().join("f1")).unwrap(), "content 1\n");
        // Staged.
        sb_git(&sb, &["add", "f0"]);
        let f = push(&sb, &repo, None, None).await.err().unwrap();
        assert!(f.lines[0].contains("1 tracked file changed"), "{:?}", f.lines);
        assert_eq!(sb_git(&sb, &["rev-parse", "main"]).trim(), tip);
        // Two files, both staged.
        std::fs::write(sb.work_dir().join("f2"), "also\n").unwrap();
        sb_git(&sb, &["add", "f2"]);
        let f = push(&sb, &repo, None, None).await.err().unwrap();
        assert!(f.lines[0].contains("2 tracked files changed"), "{:?}", f.lines);
        assert_eq!(f.uncommitted_files, Some(2));
        // The branch not checked out: nothing is refused, the files stay.
        sb_git(&sb, &["checkout", "-q", "--detach", "HEAD"]);
        let d = push(&sb, &repo, None, None).await.unwrap();
        assert!(!d.checked_out && !d.up_to_date);
        assert_eq!(sb_git(&sb, &["rev-parse", "main"]).trim(), repo.run(["rev-parse", "main"]).unwrap().trim());
        assert_eq!(std::fs::read_to_string(sb.work_dir().join("f0")).unwrap(), "edited in the sandbox\n");
        assert_eq!(d.lines("sw-test-1", "main", sb.work_dir()).last().unwrap(), "HEAD is detached in sw-test-1");
        no_leftovers(&sb);
        sb.remove();
        drop(t);
    }

    #[tokio::test]
    async fn an_untracked_file_in_the_way_is_refused_and_an_ignored_one_replaced() {
        let (t, repo) = local_repo(3);
        let sb = LocalSandbox::new().unwrap();
        first(&sb, &repo).await;
        std::fs::write(sb.work_dir().join("new.txt"), "in the way\n").unwrap();
        std::fs::write(repo.dir.join("new.txt"), "from the push\n").unwrap();
        commit(&repo.dir, "adds new.txt");
        let tip = sb_git(&sb, &["rev-parse", "main"]).trim().to_string();
        let f = push(&sb, &repo, None, None).await.err().unwrap();
        assert_eq!(f.exit(), 1);
        assert!(f.lines.iter().any(|l| l.contains("Untracked working tree file 'new.txt' would be overwritten")), "{:?}", f.lines);
        assert!(f.lines[0].contains("the sandbox's git refused the update of main"), "{:?}", f.lines);
        assert_eq!(f.old.as_deref(), Some(tip.as_str()));
        assert_eq!(sb_git(&sb, &["rev-parse", "main"]).trim(), tip);
        assert_eq!(std::fs::read_to_string(sb.work_dir().join("new.txt")).unwrap(), "in the way\n");
        no_leftovers(&sb);
        // Ignored: replaced, the branch moves.
        use std::io::Write;
        std::fs::create_dir_all(sb.work_dir().join(".git/info")).unwrap();
        let mut excl = std::fs::OpenOptions::new().create(true).append(true).open(sb.work_dir().join(".git/info/exclude")).unwrap();
        excl.write_all(b"new.txt\n").unwrap();
        drop(excl);
        let d = push(&sb, &repo, None, None).await.unwrap();
        assert!(!d.up_to_date && d.checked_out && d.old.as_deref() == Some(tip.as_str()));
        assert_eq!(sb_git(&sb, &["rev-parse", "main"]).trim(), repo.run(["rev-parse", "main"]).unwrap().trim());
        assert_eq!(std::fs::read_to_string(sb.work_dir().join("new.txt")).unwrap(), "from the push\n");
        no_leftovers(&sb);
        sb.remove();
        drop(t);
    }

    #[tokio::test]
    async fn a_branch_checked_out_in_a_linked_worktree_is_refused_by_name() {
        let (t, repo) = local_repo(3);
        let sb = LocalSandbox::new().unwrap();
        first(&sb, &repo).await;
        sb_git(&sb, &["checkout", "-q", "-b", "side"]);
        sb_git(&sb, &["worktree", "add", "-q", &sb.tmp_dir().join("wt").to_string_lossy(), "main"]);
        std::fs::write(repo.dir.join("f0"), "local\n").unwrap();
        commit(&repo.dir, "local");
        let f = push(&sb, &repo, None, None).await.err().unwrap();
        assert_eq!(f.exit(), 1);
        assert!(f.lines[0].starts_with("main is checked out in a linked worktree") && f.lines[0].contains("wt"), "{:?}", f.lines);
        assert_eq!(sb_git(&sb, &["rev-parse", "main"]).trim(), repo.run(["rev-parse", "main~1"]).unwrap().trim());
        assert_eq!(std::fs::read_to_string(sb.tmp_dir().join("wt/f0")).unwrap(), "content 0\n");
        // The same branch under another name goes through.
        let d = push(&sb, &repo, Some("main:side2"), None).await.unwrap();
        assert!(d.new_branch);
        sb.remove();
        drop(t);
    }

    #[tokio::test]
    async fn a_branch_and_a_worktree_whose_names_end_in_end_are_still_seen() {
        let (t, repo) = local_repo(3);
        let sb = LocalSandbox::new().unwrap();
        first(&sb, &repo).await;
        // A ref named `...-end`, and main checked out in a linked worktree under a path so ending.
        sb_git(&sb, &["branch", "side-end"]);
        sb_git(&sb, &["checkout", "-q", "-b", "other"]);
        sb_git(&sb, &["worktree", "add", "-q", &sb.tmp_dir().join("wt-end").to_string_lossy(), "main"]);
        std::fs::write(repo.dir.join("f0"), "local\n").unwrap();
        commit(&repo.dir, "local");
        let f = push(&sb, &repo, None, None).await.err().unwrap();
        assert_eq!(f.exit(), 1, "{:?}", f.lines);
        assert!(f.lines[0].starts_with("main is checked out in a linked worktree") && f.lines[0].contains("wt-end"), "{:?}", f.lines);
        assert_eq!(sb_git(&sb, &["rev-parse", "main"]).trim(), repo.run(["rev-parse", "main~1"]).unwrap().trim());
        assert_eq!(std::fs::read_to_string(sb.tmp_dir().join("wt-end/f0")).unwrap(), "content 0\n");
        sb.remove();
        drop(t);
    }

    #[tokio::test]
    async fn a_non_fast_forward_is_refused_and_a_tip_the_local_lacks_too() {
        let (t, repo) = local_repo(3);
        let sb = LocalSandbox::new().unwrap();
        first(&sb, &repo).await;
        // The sandbox commits on its own.
        std::fs::write(sb.work_dir().join("sandbox.txt"), "made in the sandbox\n").unwrap();
        sb_commit(&sb, "sandbox");
        let sb_tip = sb_git(&sb, &["rev-parse", "main"]).trim().to_string();
        // Locally: a sibling commit (the local does not know the sandbox's).
        std::fs::write(repo.dir.join("f0"), "local\n").unwrap();
        commit(&repo.dir, "local");
        let f = push(&sb, &repo, None, None).await.err().unwrap();
        assert_eq!(f.exit(), 1);
        assert!(f.lines[0].contains("a commit the local repository lacks: fetch first"), "{:?}", f.lines);
        assert_eq!(sb_git(&sb, &["rev-parse", "main"]).trim(), sb_tip);
        // The local learns the sandbox's commit (as a fetch would bring it) and diverges.
        ok(&repo.dir, &["fetch", "-q", &sb.work_dir().to_string_lossy(), "main:refs/heads/learned"]);
        std::fs::write(repo.dir.join("f1"), "diverged\n").unwrap();
        commit(&repo.dir, "diverged");
        let f = push(&sb, &repo, None, None).await.err().unwrap();
        assert_eq!(f.exit(), 1);
        assert!(f.lines[0].contains("is not a fast-forward of the sandbox's main"), "{:?}", f.lines);
        assert_eq!(f.old.as_deref(), Some(sb_tip.as_str()));
        assert_eq!(f.to_json()["old"], json!(sb_tip));
        assert_eq!(sb_git(&sb, &["rev-parse", "main"]).trim(), sb_tip);
        assert_eq!(std::fs::read_to_string(sb.work_dir().join("f1")).unwrap(), "content 1\n");
        // A merge of both is a fast-forward: pushed, and checked out.
        ok(&repo.dir, &["merge", "-q", "--no-edit", "learned"]);
        let d = push(&sb, &repo, None, None).await.unwrap();
        assert!(!d.up_to_date && d.checked_out && d.old.as_deref() == Some(sb_tip.as_str()));
        assert_eq!(std::fs::read_to_string(sb.work_dir().join("sandbox.txt")).unwrap(), "made in the sandbox\n");
        assert_eq!(std::fs::read_to_string(sb.work_dir().join("f1")).unwrap(), "diverged\n");
        sb.remove();
        drop(t);
    }

    #[tokio::test]
    async fn a_new_branch_not_checked_out_and_a_detached_head() {
        let (t, repo) = local_repo(3);
        let sb = LocalSandbox::new().unwrap();
        first(&sb, &repo).await;
        let d = push(&sb, &repo, Some("HEAD:feature"), None).await.unwrap();
        assert!(d.new_branch && !d.checked_out && d.old.is_none());
        assert_eq!(sb_git(&sb, &["rev-parse", "feature"]).trim(), repo.run(["rev-parse", "main"]).unwrap().trim());
        assert_eq!(sb_git(&sb, &["symbolic-ref", "HEAD"]).trim(), "refs/heads/main");
        assert_eq!(d.lines("sw-test-1", "HEAD", sb.work_dir()), vec!["To sw-test-1", " * [new branch]      HEAD -> feature", "sw-test-1 has main checked out"]);
        // Into a repository whose HEAD is detached: said so.
        sb_git(&sb, &["checkout", "-q", "--detach", "HEAD"]);
        let d = push(&sb, &repo, Some("main:refs/heads/feature2"), None).await.unwrap();
        assert!(!d.checked_out && d.new_branch);
        assert_eq!(d.lines("sw-test-1", "main", sb.work_dir()).last().unwrap(), "HEAD is detached in sw-test-1");
        // Up to date, on a branch not checked out.
        let d = push(&sb, &repo, Some("main:feature"), None).await.unwrap();
        assert!(d.up_to_date);
        assert_eq!(d.lines("sw-test-1", "main", sb.work_dir()), vec!["To sw-test-1", "Everything up-to-date", "HEAD is detached in sw-test-1"]);
        // A rev: HEAD~1 to a new branch.
        let d = push(&sb, &repo, Some("HEAD~1:older"), None).await.unwrap();
        assert!(d.new_branch && !d.checked_out && d.old.is_none() && d.head_branch.is_none(), "{d:?}");
        assert_eq!(sb_git(&sb, &["rev-parse", "older"]).trim(), repo.run(["rev-parse", "main~1"]).unwrap().trim());
        // A fast-forward of one not checked out: git's line shape.
        let d = push(&sb, &repo, Some("main:older"), None).await.unwrap();
        let old = repo.run(["rev-parse", "main~1"]).unwrap().trim().to_string();
        let new = repo.run(["rev-parse", "main"]).unwrap().trim().to_string();
        assert_eq!(d.lines("sw-test-1", "main", sb.work_dir()), ["To sw-test-1", &format!("   {}..{}  main -> older", &old[..7], &new[..7]), "HEAD is detached in sw-test-1"]);
        assert_eq!(d.to_json()["old"], json!(old));
        assert_eq!(d.to_json()["new"], json!(new));
        assert_eq!(d.to_json()["checked_out"], json!(false));
        assert_eq!(d.to_json()["forced"], json!(false));
        no_leftovers(&sb);
        sb.remove();
        drop(t);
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
    /// gets pushes as any sandbox does: a branch by name is made and not checked out, said so,
    /// and HEAD stays on the commit. A sha256 one is refused by name, as any.
    #[tokio::test]
    async fn a_sandbox_made_from_a_commit_id_gets_pushes_to_branches_and_keeps_its_detached_head() {
        let (t, repo) = local_repo(4);
        let sb = LocalSandbox::new().unwrap();
        let c1 = ok(&repo.dir, &["rev-parse", "main~2"]).trim().to_string();
        sandbox_from_commit(&sb, &repo.dir, &c1, 2);
        // A branch by name: made, not checked out, and said so; the working tree stays the commit's.
        let d = push(&sb, &repo, Some("main:fix"), None).await.unwrap();
        assert!(d.new_branch && !d.checked_out && d.old.is_none() && d.head_branch.is_none() && d.shallow_depth.is_none(), "{d:?}");
        assert_eq!(sb_git(&sb, &["rev-parse", "fix"]).trim(), repo.run(["rev-parse", "main"]).unwrap().trim());
        assert_eq!(d.lines("sw-test-1", "main", sb.work_dir()), vec!["To sw-test-1", " * [new branch]      main -> fix", "HEAD is detached in sw-test-1"]);
        assert_eq!(sb_git(&sb, &["rev-parse", "HEAD"]).trim(), c1, "HEAD stays on the commit");
        assert!(sb.work_dir().join("f0").is_file() && !sb.work_dir().join("f2").exists(), "the working tree is the commit's");
        // The shallow boundary is a base the local repository has: one commit more lands.
        let d = push(&sb, &repo, Some("main~1:older"), None).await.unwrap();
        assert!(d.new_branch && !d.checked_out, "{d:?}");
        assert_eq!(sb_git(&sb, &["rev-parse", "older"]).trim(), repo.run(["rev-parse", "main~1"]).unwrap().trim());
        assert_eq!(sb_git(&sb, &["rev-list", "--count", "older"]).trim(), "3", "the boundary, one behind it, and the pushed commit");
        // Up to date.
        let d = push(&sb, &repo, Some("main:fix"), None).await.unwrap();
        assert!(d.up_to_date);
        no_leftovers(&sb);
        // A sandbox made from a 64-digit id is a sha256 repository: refused by name, as any.
        let t2 = TempDir::new("up").unwrap();
        let up = t2.path().join("up");
        std::fs::create_dir_all(&up).unwrap();
        ok(&up, &["init", "-q", "-b", "main", "--object-format=sha256"]);
        std::fs::write(up.join("f0"), "content 0\n").unwrap();
        commit(&up, "one");
        let id = ok(&up, &["rev-parse", "HEAD"]).trim().to_string();
        assert_eq!(id.len(), 64);
        let sb2 = LocalSandbox::new().unwrap();
        sandbox_from_commit(&sb2, &up, &id, 1);
        assert_eq!(sb_git(&sb2, &["rev-parse", "--show-object-format"]).trim(), "sha256");
        let f = push(&sb2, &repo, Some("main:fix"), None).await.err().unwrap();
        assert!(f.lines[0].contains("sha256"), "{:?}", f.lines);
        sb.remove();
        sb2.remove();
        drop(t);
        drop(t2);
    }

    #[tokio::test]
    async fn an_unborn_head_naming_the_branch_gets_it_checked_out() {
        let (t, repo) = local_repo(3);
        let sb = LocalSandbox::new().unwrap();
        std::fs::create_dir_all(sb.work_dir()).unwrap();
        Command::new("git").args(["init", "-q", "-b", "main"]).arg(sb.work_dir()).output().unwrap();
        std::fs::write(sb.work_dir().join("notes.txt"), "kept\n").unwrap();
        let d = push(&sb, &repo, None, None).await.unwrap();
        assert!(d.new_branch && d.checked_out);
        assert_eq!(sb_git(&sb, &["symbolic-ref", "HEAD"]).trim(), "refs/heads/main");
        assert_eq!(sb_git(&sb, &["rev-parse", "HEAD"]).trim(), repo.run(["rev-parse", "main"]).unwrap().trim());
        assert_eq!(std::fs::read_to_string(sb.work_dir().join("notes.txt")).unwrap(), "kept\n");
        assert_eq!(std::fs::read_to_string(sb.work_dir().join("f0")).unwrap(), "content 0\n");
        // An unborn HEAD on another branch: the branch is made, not checked out.
        let sb2 = LocalSandbox::new().unwrap();
        std::fs::create_dir_all(sb2.work_dir()).unwrap();
        Command::new("git").args(["init", "-q", "-b", "other"]).arg(sb2.work_dir()).output().unwrap();
        let d = push(&sb2, &repo, None, None).await.unwrap();
        assert!(d.new_branch && !d.checked_out);
        assert_eq!(sb_git(&sb2, &["symbolic-ref", "HEAD"]).trim(), "refs/heads/other");
        assert_eq!(sb_git(&sb2, &["rev-parse", "main"]).trim(), repo.run(["rev-parse", "main"]).unwrap().trim());
        assert!(!sb2.work_dir().join("f0").exists());
        // An unborn HEAD naming the branch, with a file in the way: git's word, nothing changed.
        let sb3 = LocalSandbox::new().unwrap();
        std::fs::create_dir_all(sb3.work_dir()).unwrap();
        Command::new("git").args(["init", "-q", "-b", "main"]).arg(sb3.work_dir()).output().unwrap();
        std::fs::write(sb3.work_dir().join("f0"), "in the way\n").unwrap();
        let f = push(&sb3, &repo, None, None).await.err().unwrap();
        assert_eq!(f.exit(), 1);
        assert!(f.lines.iter().any(|l| l.contains("Untracked working tree file 'f0'")), "{:?}", f.lines);
        assert_eq!(sb_git(&sb3, &["symbolic-ref", "HEAD"]).trim(), "refs/heads/main");
        assert!(!sb3.work_dir().join("f1").exists());
        assert_eq!(std::fs::read_to_string(sb3.work_dir().join("f0")).unwrap(), "in the way\n");
        sb.remove();
        sb2.remove();
        sb3.remove();
        drop(t);
    }

    #[tokio::test]
    async fn a_shallow_sandbox_and_a_fork_beyond_its_boundary_is_refused_with_nothing_changed() {
        let (t, repo) = local_repo(4);
        let sb = LocalSandbox::new().unwrap();
        // First push: shallow at depth 0, so the sandbox has only the tip (its boundary).
        let d = push(&sb, &repo, None, Some(0)).await.unwrap();
        assert_eq!(d.shallow_depth, Some(0));
        let boundary = sb_git(&sb, &["rev-parse", "HEAD"]).trim().to_string();
        assert_eq!(sb_git(&sb, &["rev-list", "--count", "HEAD"]).trim(), "1");
        // Locally: a commit forked from the boundary's parent, beyond the sandbox's history.
        ok(&repo.dir, &["checkout", "-q", "-b", "fork", "main~1"]);
        std::fs::write(repo.dir.join("fork.txt"), "fork\n").unwrap();
        commit(&repo.dir, "fork");
        let f = push(&sb, &repo, Some("fork:newbr"), None).await.err().unwrap();
        assert_eq!(f.exit(), 1);
        assert!(f.lines[0].contains("does not reach far enough"), "{:?}", f.lines);
        assert_eq!(sb_git(&sb, &["rev-parse", "HEAD"]).trim(), boundary);
        assert_eq!(sb_env(&sb).args(["rev-parse", "--verify", "-q", "refs/heads/newbr"]).output().unwrap().status.code(), Some(1));
        assert!(!sb.work_dir().join("fork.txt").exists());
        no_leftovers(&sb);
        // A commit on top of the boundary is reached: pushed, with its history bundled.
        ok(&repo.dir, &["checkout", "-q", "main"]);
        std::fs::write(repo.dir.join("after.txt"), "after\n").unwrap();
        commit(&repo.dir, "after");
        let d = push(&sb, &repo, None, None).await.unwrap();
        assert!(!d.up_to_date && d.checked_out && d.old.as_deref() == Some(boundary.as_str()));
        assert_eq!(sb_git(&sb, &["rev-parse", "HEAD"]).trim(), repo.run(["rev-parse", "main"]).unwrap().trim());
        assert_eq!(std::fs::read_to_string(sb.work_dir().join("after.txt")).unwrap(), "after\n");
        assert_eq!(sb_git(&sb, &["rev-list", "--count", "HEAD"]).trim(), "2");
        // The fork merged into main: still refused, since its parent stays beyond the boundary.
        let before = sb_git(&sb, &["rev-parse", "HEAD"]).trim().to_string();
        let after = repo.run(["rev-parse", "main"]).unwrap().trim().to_string();
        ok(&repo.dir, &["merge", "-q", "--no-edit", "fork"]);
        let f = push(&sb, &repo, None, None).await.err().unwrap();
        assert_eq!(f.exit(), 1);
        assert!(f.lines[0].contains("does not reach far enough"), "{:?}", f.lines);
        assert_eq!(sb_git(&sb, &["rev-parse", "HEAD"]).trim(), before);
        assert!(!sb.work_dir().join("fork.txt").exists());
        no_leftovers(&sb);
        // A fork from the boundary itself, merged: pushed.
        ok(&repo.dir, &["reset", "-q", "--hard", &after]);
        ok(&repo.dir, &["checkout", "-q", "-b", "fork2", "main"]);
        std::fs::write(repo.dir.join("fork2.txt"), "fork2\n").unwrap();
        commit(&repo.dir, "fork2");
        ok(&repo.dir, &["checkout", "-q", "main"]);
        std::fs::write(repo.dir.join("main2.txt"), "main2\n").unwrap();
        commit(&repo.dir, "main2");
        ok(&repo.dir, &["merge", "-q", "--no-edit", "fork2"]);
        let d = push(&sb, &repo, None, None).await.unwrap();
        assert!(d.checked_out && !d.up_to_date && !d.new_branch, "{d:?}");
        assert_eq!(std::fs::read_to_string(sb.work_dir().join("fork2.txt")).unwrap(), "fork2\n");
        no_leftovers(&sb);
        sb.remove();
        drop(t);
    }

    #[tokio::test]
    async fn hooks_on_neither_side_ever_run() {
        let (t, repo) = local_repo(3);
        let marker = t.path().join("marker");
        let hook = |dir: &Path, n: &str| {
            let p = dir.join(n);
            std::fs::write(&p, format!("#!/bin/sh\ntouch '{}'\n", marker.display())).unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        for n in ["pre-push", "post-checkout", "post-merge", "pre-commit", "reference-transaction", "post-index-change"] {
            hook(&repo.dir.join(".git/hooks"), n);
        }
        let sb = LocalSandbox::new().unwrap();
        let d = push(&sb, &repo, None, None).await.unwrap();
        assert_eq!(d.shallow_depth, Some(20), "{:?}", d);
        assert!(!marker.exists(), "a local hook ran");
        // The receiving side's, then an update.
        let hooks = sb.work_dir().join(".git/hooks");
        std::fs::create_dir_all(&hooks).unwrap();
        for n in ["pre-receive", "update", "post-receive", "post-update", "push-to-checkout", "post-checkout", "post-merge", "reference-transaction", "pre-push"] {
            hook(&hooks, n);
        }
        std::fs::write(repo.dir.join("f0"), "local\n").unwrap();
        commit(&repo.dir, "local");
        push(&sb, &repo, None, None).await.unwrap();
        push(&sb, &repo, Some("main:other"), None).await.unwrap();
        assert!(!marker.exists(), "a hook ran");
        // They are live ones: git runs them when hostside's core.hooksPath is not there.
        let c = Command::new("git").arg("-C").arg(sb.work_dir()).args(["update-ref", "refs/heads/probe", "HEAD"]).env_clear().env("PATH", std::env::var_os("PATH").unwrap()).env("HOME", "/nonexistent").env("GIT_CONFIG_NOSYSTEM", "1").output().unwrap();
        assert!(c.status.success());
        assert!(marker.exists(), "the hooks were not live");
        sb.remove();
        drop(t);
    }

    #[tokio::test]
    async fn over_the_cap_is_refused_before_a_byte() {
        let (t, repo) = local_repo(2);
        // 3 MiB of what gzip cannot shrink (an xorshift's low bytes).
        let mut rnd = vec![0u8; 3 << 20];
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        for b in rnd.iter_mut() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = x as u8;
        }
        std::fs::write(repo.dir.join("big.bin"), &rnd).unwrap();
        commit(&repo.dir, "big");
        let sb = LocalSandbox::with_cap(1 << 20).unwrap();
        let f = push(&sb, &repo, None, None).await.err().unwrap();
        assert_eq!(f.exit(), 1);
        assert!(f.lines[0].contains("pack to 3 MiB, over your upload cap of 1 MiB") && f.lines[0].contains("--history"), "{:?}", f.lines);
        assert!(!sb.work_dir().exists(), "nothing was uploaded");
        assert_eq!(sb.uploads(), 0);
        // A bigger cap lets it through.
        let sb = LocalSandbox::with_cap(8 << 20).unwrap();
        let d = push(&sb, &repo, None, Some(1)).await.unwrap();
        assert_eq!(d.shallow_depth, Some(1));
        assert_eq!(sb.uploads(), 1);
        // An update over the cap: refused too, before its byte, the branch unmoved.
        for b in rnd.iter_mut() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = x as u8;
        }
        std::fs::write(repo.dir.join("big2.bin"), &rnd).unwrap();
        commit(&repo.dir, "big2");
        let tip = sb_git(&sb, &["rev-parse", "main"]).trim().to_string();
        sb.set_cap(1 << 20);
        sb.reset_calls();
        let f = push(&sb, &repo, None, None).await.err().unwrap();
        assert_eq!(f.exit(), 1);
        assert!(f.lines[0].contains("over your upload cap"), "{:?}", f.lines);
        assert_eq!(sb.uploads(), 0, "nothing was uploaded for the update (the counts were reset)");
        assert!(!sb.work_dir().join("big2.bin").exists());
        assert_eq!(sb_git(&sb, &["rev-parse", "main"]).trim(), tip);
        // Nothing was made in the sandbox before the refusal, so nothing was cleaned there:
        // the kind, the version, the facts, the status, and that is all.
        assert_eq!(sb.calls(), 4, "no cleanup call after a refusal that changed nothing");
        sb.remove();
        drop(t);
    }

    #[tokio::test]
    async fn unanswered_calls_are_four_once_anything_may_have_changed() {
        let (t, repo) = local_repo(3);
        // The first sandbox call (the read of /work/sandbox) is not answered: a read, 1.
        let sb = LocalSandbox::new().unwrap();
        sb.leave_unanswered(&[1]);
        let f = push(&sb, &repo, None, None).await.err().unwrap();
        assert_eq!(f.exit(), 1);
        assert!(f.lines[0].contains("did not answer the read of /work/sandbox"), "{:?}", f.lines);
        assert!(!sb.work_dir().exists());
        // The upload (call 4: the kind, the sandbox's git version, the status, then it) is not
        // answered: 4, and the line says how to look.
        let sb = LocalSandbox::new().unwrap();
        sb.leave_unanswered(&[4]);
        let f = push(&sb, &repo, None, None).await.err().unwrap();
        assert_eq!(f.exit(), 4);
        assert_eq!(f.to_json()["outcome"], "unknown");
        assert!(f.lines[0].starts_with("the broker did not answer the upload of the repository: what the sandbox holds is not known; `hostside run sw-test-1 git -C") && f.lines[0].ends_with("log -1` shows its HEAD"), "{:?}", f.lines);
        // The update's push (the last call before the cleanup) is not answered: 4.
        let sb = LocalSandbox::new().unwrap();
        first(&sb, &repo).await;
        std::fs::write(repo.dir.join("f0"), "local\n").unwrap();
        commit(&repo.dir, "local");
        sb.reset_calls();
        // Calls: 1 the kind, 2 the version, 3 the facts, 4 the status, 5 the upload, 6 the fetch, 7 the push.
        sb.leave_unanswered(&[7]);
        let f = push(&sb, &repo, None, None).await.err().unwrap();
        assert_eq!(f.exit(), 4, "{:?}", f.lines);
        assert!(f.lines[0].starts_with("the broker did not answer the update:"), "{:?}", f.lines);
        assert_eq!(f.to_json()["outcome"], "unknown");
        // The temporary ref and file are removed anyway.
        assert!(sb_git(&sb, &["for-each-ref", "--format=%(refname)", "refs/hostside/"]).trim().is_empty());
        sb.remove();
        // A commit the sandbox has already (no bundle): the push is not answered once the
        // temporary ref was made from it: 4, as the branch may have moved.
        let sb = LocalSandbox::new().unwrap();
        first(&sb, &repo).await;
        sb.reset_calls();
        // Calls: 1 the kind, 2 the version, 3 the facts, 4 the temporary ref, 5 the push.
        sb.leave_unanswered(&[5]);
        let f = push(&sb, &repo, Some("main:other"), None).await.err().unwrap();
        assert_eq!(f.exit(), 4, "{:?}", f.lines);
        assert_eq!(f.to_json()["outcome"], "unknown");
        assert!(f.lines[0].starts_with("the broker did not answer the update: what the sandbox holds is not known"), "{:?}", f.lines);
        drop(t);
    }

    #[tokio::test]
    async fn a_broker_refusal_goes_back_to_the_caller() {
        let (t, repo) = local_repo(2);
        let sb = LocalSandbox::new().unwrap();
        sb.refuse_uploads(true);
        let f = push(&sb, &repo, None, None).await.err().unwrap();
        assert_eq!(f.exit(), 1);
        assert!(matches!(f.broker, Some(api::Error::Broker { .. })));
        assert!(!sb.work_dir().join(".git").exists());
        sb.remove();
        drop(t);
    }

    #[tokio::test]
    async fn a_git_failure_in_the_sandbox_is_three_with_its_tail() {
        let (t, repo) = local_repo(3);
        let sb = LocalSandbox::new().unwrap();
        first(&sb, &repo).await;
        std::fs::write(repo.dir.join("f0"), "local\n").unwrap();
        commit(&repo.dir, "local");
        // A `git` in the sandbox whose fetch fails.
        let fake = t.path().join("fake");
        std::fs::create_dir_all(&fake).unwrap();
        let real = Command::new("which").arg("git").output().unwrap();
        let real = String::from_utf8_lossy(&real.stdout).trim().to_string();
        std::fs::write(fake.join("git"), format!("#!/bin/sh\ncase \"$*\" in *fetch*) echo 'boom: no room' >&2; exit 77;; esac\nexec '{real}' \"$@\"\n")).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(fake.join("git"), std::fs::Permissions::from_mode(0o755)).unwrap();
        sb.set_path(std::ffi::OsString::from(format!("{}:{}", fake.display(), std::env::var("PATH").unwrap())));
        let f = push(&sb, &repo, None, None).await.err().unwrap();
        assert_eq!(f.exit(), 3);
        assert!(f.lines[0].contains("ended with 77") && f.lines[0].contains("boom: no room"), "{:?}", f.lines);
        assert_eq!(f.to_json()["outcome"], "failed");
        assert_eq!(f.to_json()["tail"], "boom: no room");
        assert_eq!(sb_git(&sb, &["rev-parse", "main"]).trim(), repo.run(["rev-parse", "main~1"]).unwrap().trim());
        no_leftovers(&sb);
        sb.remove();
        drop(t);
    }

    #[tokio::test]
    async fn the_local_side_refuses_before_anything_is_sent() {
        let (t, repo) = local_repo(2);
        let sb = LocalSandbox::new().unwrap();
        let f = push(&sb, &repo, Some("nosuch"), None).await.err().unwrap();
        assert_eq!(f.exit(), 1);
        assert!(f.lines[0].contains("`nosuch` is not a branch here"), "{:?}", f.lines);
        let mut st = St { sb: &sb, name: "b", dir: repo.dir.clone(), refspec: Some("main:main"), history: None, force: true, p: Printer { json: true }, stopped: false, may_have_changed: false, in_sandbox: None, local_tmp: None, again_fired: false, f: Failed::default() };
        let f = st.go(&mut std::future::pending(), &mut std::future::pending()).await.err().unwrap();
        assert!(f.lines[0].contains("forced push"), "{:?}", f.lines);
        // Not a repository; a --history over the most.
        let plain = t.path().join("plain");
        std::fs::create_dir_all(&plain).unwrap();
        let mut st = St { sb: &sb, name: "b", dir: plain.clone(), refspec: None, history: None, force: false, p: Printer { json: true }, stopped: false, may_have_changed: false, in_sandbox: None, local_tmp: None, again_fired: false, f: Failed::default() };
        let f = st.go(&mut std::future::pending(), &mut std::future::pending()).await.err().unwrap();
        assert!(f.lines[0].contains("is not a git repository"), "{:?}", f.lines);
        let f = push(&sb, &repo, None, Some(10001)).await.err().unwrap();
        assert!(f.lines[0].contains("--history takes 0 to 10000"), "{:?}", f.lines);
        assert_eq!(sb.calls(), 0);
        sb.remove();
        drop(t);
    }

    /// A stand-in `git` for the sandbox: the real one behind a script, with `body` before
    /// the `exec`; `PATH` is the sandbox's commands'.
    fn fake_git(t: &TempDir, sb: &LocalSandbox, body: &str) -> PathBuf {
        let fake = t.path().join("fake");
        std::fs::create_dir_all(&fake).unwrap();
        let real = Command::new("which").arg("git").output().unwrap();
        let real = String::from_utf8_lossy(&real.stdout).trim().to_string();
        std::fs::write(fake.join("git"), format!("#!/bin/sh\n{body}\nexec '{real}' \"$@\"\n")).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(fake.join("git"), std::fs::Permissions::from_mode(0o755)).unwrap();
        sb.set_path(std::ffi::OsString::from(format!("{}:{}", fake.display(), std::env::var("PATH").unwrap())));
        fake
    }

    #[tokio::test]
    async fn a_first_push_from_a_subdirectory_of_the_repository_pushes_it_whole() {
        let (t, repo) = local_repo(3);
        let sub = repo.dir.join("deep");
        std::fs::create_dir_all(&sub).unwrap();
        let from = LocalRepo::discover(&sub).unwrap();
        let sb = LocalSandbox::new().unwrap();
        let d = push(&sb, &from, None, None).await.unwrap_or_else(|f| panic!("{:?} {:?}", f.lines, f.tail));
        assert_eq!((d.shallow_depth, d.new_branch), (Some(20), true));
        assert_eq!(sb_git(&sb, &["rev-parse", "HEAD"]).trim(), repo.run(["rev-parse", "HEAD"]).unwrap().trim());
        assert_eq!(std::fs::read_to_string(sb.work_dir().join("f2")).unwrap(), "content 2\n");
        // An update from there too: the bundle's objects are the repository's.
        std::fs::write(repo.dir.join("f0"), "local\n").unwrap();
        commit(&repo.dir, "local");
        let d = push(&sb, &from, None, None).await.unwrap_or_else(|f| panic!("{:?} {:?}", f.lines, f.tail));
        assert!(!d.up_to_date && d.checked_out);
        assert_eq!(std::fs::read_to_string(sb.work_dir().join("f0")).unwrap(), "local\n");
        no_leftovers(&sb);
        sb.remove();
        drop(t);
    }

    #[tokio::test]
    async fn a_stat_dirty_tree_is_clean_staged_files_on_an_unborn_head_count_and_no_read_takes_a_lock() {
        let (t, repo) = local_repo(3);
        let sb = LocalSandbox::new().unwrap();
        // What the sandbox's git is asked, to see every run's flags.
        let log = t.path().join("git.log");
        fake_git(&t, &sb, &format!("echo \"$*\" >> '{}'\n", log.display()));
        let d = push(&sb, &repo, None, None).await.unwrap();
        assert_eq!(d.shallow_depth, Some(20));
        // A file whose stat changed and nothing else (a touch): clean, the push goes through.
        let f0 = sb.work_dir().join("f0");
        // An old time, not now: a stat within the index's own second is "racy" and git
        // rereads the file, which would hide the bug this checks.
        assert!(Command::new("touch").args(["-t", "202001010000"]).arg(&f0).status().unwrap().success());
        std::fs::write(repo.dir.join("f0"), "local\n").unwrap();
        commit(&repo.dir, "local");
        let d = push(&sb, &repo, None, None).await.unwrap_or_else(|f| panic!("{:?}", f.lines));
        assert!(!d.up_to_date && d.checked_out);
        assert_eq!(std::fs::read_to_string(&f0).unwrap(), "local\n");
        // Every git run in the sandbox, the reading ones included, takes no optional lock; the
        // one receive-pack git itself execs is not ours.
        let asked = std::fs::read_to_string(&log).unwrap();
        let runs: Vec<&str> = asked.lines().filter(|l| !l.ends_with(" receive-pack")).collect();
        assert!(runs.iter().any(|l| l.contains(" rev-parse --is-bare-repository")) && runs.iter().any(|l| l.contains(" for-each-ref")) && runs.iter().any(|l| l.contains(" status --porcelain")), "{asked}");
        for l in runs.iter().filter(|l| **l != "--version") {
            assert!(l.starts_with("--no-optional-locks -c core.hooksPath=/dev/null -C "), "{l}");
        }
        assert!(!sb.work_dir().join(".git/index.lock").exists());
        // Staged files on an unborn HEAD naming the branch: refused by name, nothing changed.
        let sb2 = LocalSandbox::new().unwrap();
        std::fs::create_dir_all(sb2.work_dir()).unwrap();
        Command::new("git").args(["init", "-q", "-b", "main"]).arg(sb2.work_dir()).output().unwrap();
        std::fs::write(sb2.work_dir().join("f0"), "staged\n").unwrap();
        sb_git(&sb2, &["add", "f0"]);
        let f = push(&sb2, &repo, None, None).await.err().unwrap();
        assert_eq!(f.exit(), 1);
        assert!(f.lines[0].contains("main is checked out in") && f.lines[0].contains("1 tracked file changed (staged or not)"), "{:?}", f.lines);
        assert_eq!(f.uncommitted_files, Some(1));
        assert_eq!(sb_git(&sb2, &["symbolic-ref", "HEAD"]).trim(), "refs/heads/main");
        assert_eq!(sb_env(&sb2).args(["rev-parse", "--verify", "-q", "refs/heads/main"]).output().unwrap().status.code(), Some(1));
        assert_eq!(std::fs::read_to_string(sb2.work_dir().join("f0")).unwrap(), "staged\n");
        assert!(!sb2.work_dir().join("f1").exists());
        assert_eq!(sb2.uploads(), 0);
        sb.remove();
        sb2.remove();
        drop(t);
    }

    #[tokio::test]
    async fn a_second_signal_during_the_update_ends_at_once() {
        let (t, repo) = local_repo(3);
        let sb = LocalSandbox::new().unwrap();
        first(&sb, &repo).await;
        std::fs::write(repo.dir.join("f0"), "local\n").unwrap();
        commit(&repo.dir, "local");
        // A sandbox git whose push says when it begins, then takes a while.
        let began = t.path().join("push-began");
        fake_git(&t, &sb, &format!("case \"$*\" in *' push --receive-pack'*) touch '{}'; sleep 5; exit 1;; esac\n", began.display()));
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let (again_tx, again_rx) = tokio::sync::oneshot::channel::<()>();
        // As the binary's: `async` blocks, spent once polled to their end.
        let stop = Box::pin(async move {
            let _ = stop_rx.await;
        });
        let again = Box::pin(async move {
            let _ = again_rx.await;
        });
        let req = Request { name: "sw-test-1", dir: &repo.dir, refspec: None, history: None, force: false };
        let run = run_with(&sb, &req, true, stop, again);
        tokio::pin!(run);
        let signals = async {
            while !began.exists() {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            stop_tx.send(()).unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            again_tx.send(()).unwrap();
            std::future::pending::<()>().await;
        };
        tokio::pin!(signals);
        let code = tokio::select! {
            biased;
            _ = &mut signals => panic!("the signals came and went before the push ended"),
            r = &mut run => r.unwrap(),
        };
        assert_eq!(code, 130);
        sb.remove();
        drop(t);
    }

    #[tokio::test]
    async fn a_repository_above_the_work_directory_is_not_taken_for_the_sandbox_s() {
        let (t, repo) = local_repo(2);
        // The stand-in's root is a bare repository; the sandbox's directory is a plain one under
        // it. Without the ceiling, git would find the one above and call the sandbox bare.
        let root = t.path().join("vm");
        std::fs::create_dir_all(&root).unwrap();
        Command::new("git").args(["init", "-q", "--bare", "-b", "main"]).arg(&root).output().unwrap();
        let sb = LocalSandbox::at(root.clone()).unwrap();
        std::fs::create_dir_all(sb.work_dir()).unwrap();
        std::fs::write(sb.work_dir().join("readme.txt"), "x").unwrap();
        let f = push(&sb, &repo, None, None).await.err().unwrap();
        assert_eq!(f.exit(), 1);
        assert!(f.lines[0].contains("is not empty and holds no repository"), "{:?}", f.lines);
        assert_eq!(sb.uploads(), 0);
        sb.remove();
        drop(t);
    }

    #[tokio::test]
    async fn an_old_git_in_the_sandbox_is_refused_by_name_and_asked_once() {
        let (t, repo) = local_repo(2);
        let sb = LocalSandbox::new().unwrap();
        let asked = t.path().join("asked");
        let fake = t.path().join("fake");
        std::fs::create_dir_all(&fake).unwrap();
        let real = Command::new("which").arg("git").output().unwrap();
        let real = String::from_utf8_lossy(&real.stdout).trim().to_string();
        let stands_in = |says: &str| {
            std::fs::write(fake.join("git"), format!("#!/bin/sh\nif [ \"$1\" = --version ]; then echo x >> '{}'; echo '{}'; exit 0; fi\nexec '{}' \"$@\"\n", asked.display(), says, real)).unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(fake.join("git"), std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        stands_in("git version 2.31.1");
        sb.set_path(std::ffi::OsString::from(format!("{}:{}", fake.display(), std::env::var("PATH").unwrap())));
        let f = push(&sb, &repo, None, None).await.err().unwrap();
        assert_eq!(f.exit(), 1);
        assert_eq!(f.lines[0], "the sandbox's git 2.31 is too old: hostside git needs 2.32 or later", "{:?}", f.lines);
        assert_eq!(f.to_json()["outcome"], "refused");
        assert_eq!(sb.uploads(), 0);
        assert!(!sb.work_dir().exists());
        assert_eq!(std::fs::read_to_string(&asked).unwrap().lines().count(), 1, "asked once");
        // A version that cannot be read: refused too.
        stands_in("hg 6");
        let f = push(&sb, &repo, None, None).await.err().unwrap();
        assert_eq!(f.exit(), 1);
        assert_eq!(f.lines[0], "cannot read the sandbox's git's version from \"hg 6\"", "{:?}", f.lines);
        // 2.32 exactly passes (asked once per push), and a bare repository is still said so.
        stands_in("git version 2.32.0 (Apple Git-145)");
        let d = push(&sb, &repo, None, None).await.unwrap();
        assert_eq!(d.shallow_depth, Some(20));
        assert_eq!(std::fs::read_to_string(&asked).unwrap().lines().count(), 3);
        sb.remove();
        drop(t);
    }

    #[tokio::test]
    async fn thousands_of_refs_are_asked_of_the_local_repository_without_a_deadlock() {
        // Both pipes fill long before the end: 4,000 names in, as many answers out.
        let (t, repo) = local_repo(3);
        let head = repo.run(["rev-parse", "HEAD"]).unwrap().trim().to_string();
        let mut shas: Vec<String> = (0..4_000).map(|i| format!("{i:040x}")).collect();
        shas.push(head.clone());
        let (r2, s2) = (repo.clone(), shas.clone());
        let has = tokio::time::timeout(std::time::Duration::from_secs(120), tokio::task::spawn_blocking(move || has_commits(&r2, &s2))).await.expect("git cat-file --batch-check answered").unwrap();
        let has = has.unwrap();
        assert_eq!(has.into_iter().collect::<Vec<_>>(), vec![head]);
        // Nothing to ask: nothing is run.
        assert!(has_commits(&repo, &[]).unwrap().is_empty());
        drop(t);
    }

    #[tokio::test]
    async fn an_ancestor_behind_the_shallow_boundary_is_refused_as_one() {
        let (t, repo) = local_repo(4);
        let sb = LocalSandbox::new().unwrap();
        // Shallow at depth 0: the sandbox has the tip alone, its boundary.
        push(&sb, &repo, None, Some(0)).await.unwrap();
        let boundary = sb_git(&sb, &["rev-parse", "HEAD"]).trim().to_string();
        // An ancestor of the boundary, to a new branch: the sandbox's history stops before it.
        let f = push(&sb, &repo, Some("HEAD~1:older"), None).await.err().unwrap();
        assert_eq!(f.exit(), 1, "{:?} {:?}", f.lines, f.tail);
        assert!(f.lines[0].contains("the sandbox's history does not reach far enough"), "{:?}", f.lines);
        assert!(f.tail.is_none());
        assert_eq!(sb.uploads(), 1, "no bundle was made or uploaded");
        assert_eq!(sb_env(&sb).args(["rev-parse", "--verify", "-q", "refs/heads/older"]).output().unwrap().status.code(), Some(1));
        no_leftovers(&sb);
        // The tip itself to a new branch: the sandbox has it, so no bundle is needed.
        let d = push(&sb, &repo, Some("HEAD:again"), None).await.unwrap();
        assert!(d.new_branch && !d.checked_out);
        assert_eq!(sb.uploads(), 1);
        assert_eq!(sb_git(&sb, &["rev-parse", "again"]).trim(), boundary);
        sb.remove();
        drop(t);
    }

    #[tokio::test]
    async fn to_box_is_printed_once_on_success_and_not_on_a_refusal() {
        let (t, repo) = local_repo(3);
        let sb = LocalSandbox::new().unwrap();
        // stderr, swapped for a file while a push runs as the binary's does (the other tests'
        // printers print nothing).
        let file = t.path().join("stderr");
        let capture = || {
            let f = std::fs::File::create(&file).unwrap();
            use std::os::unix::io::AsRawFd;
            let saved = unsafe { libc::dup(2) };
            assert!(saved >= 0 && unsafe { libc::dup2(f.as_raw_fd(), 2) } >= 0);
            saved
        };
        let restore = |saved: i32| {
            unsafe {
                libc::dup2(saved, 2);
                libc::close(saved);
            }
        };
        let req = Request { name: "sw-test-1", dir: &repo.dir, refspec: None, history: Some(1), force: false };
        let saved = capture();
        let r = run_with(&sb, &req, false, std::future::pending(), std::future::pending()).await;
        restore(saved);
        assert_eq!(r.unwrap(), 0);
        let err = std::fs::read_to_string(&file).unwrap();
        assert_eq!(err.lines().filter(|l| l.starts_with("To ")).count(), 1, "{err}");
        assert!(err.starts_with("To sw-test-1\n"), "{err}");
        // A refusal after the sandbox was looked at: no `To` line at all.
        let req = Request { name: "sw-test-1", dir: &repo.dir, refspec: None, history: Some(1), force: false };
        let saved = capture();
        let r = run_with(&sb, &req, false, std::future::pending(), std::future::pending()).await;
        restore(saved);
        assert_eq!(r.unwrap(), 1);
        let err = std::fs::read_to_string(&file).unwrap();
        assert!(!err.contains("To sw-test-1"), "{err}");
        assert!(err.contains("--history is for a first push"), "{err}");
        sb.remove();
        drop(t);
    }

    #[test]
    fn facts_are_parsed() {
        let out = "gitdir /work/sandbox/.git\nnotbare\nformat sha1\nhead branch refs/heads/main\nprogress MERGE_HEAD\nrefs-begin\n1111111111111111111111111111111111111111 refs/heads/main\n2222222222222222222222222222222222222222 refs/tags/v1\nrefs-end\nshallow 3333333333333333333333333333333333333333\ndst 1111111111111111111111111111111111111111\nworktrees-begin\nworktree /work/sandbox\nHEAD 1111111111111111111111111111111111111111\nbranch refs/heads/main\n\nworktree /work/wt\nHEAD 1111111111111111111111111111111111111111\ndetached\n\nworktrees-end\ndirty yes 2\nhas no\n";
        let f = parse_facts(out, Path::new("/work/sandbox")).unwrap();
        assert!(!f.bare && f.format == "sha1");
        assert_eq!(f.head_branch.as_deref(), Some("main"));
        assert_eq!(f.progress, vec!["MERGE_HEAD"]);
        assert_eq!(f.tips.len(), 2);
        assert_eq!(f.shallow, vec!["3333333333333333333333333333333333333333"]);
        assert_eq!(f.dst.as_deref(), Some("1111111111111111111111111111111111111111"));
        assert_eq!(f.worktrees.len(), 2);
        assert_eq!(f.worktrees[1].branch, None);
        assert_eq!(f.worktrees[1].path, PathBuf::from("/work/wt"));
        assert_eq!(f.dirty, Some(2));
        assert!(!f.has_commit);
        assert!(parse_facts("invalid fatal: not a git repository\n", Path::new("/w")).unwrap_err().contains("/w/.git is no repository: fatal"));
        let f = parse_facts("gitdir /x\nbare\nformat sha1\nrefs-begin\nrefs-end\ndst none\nworktrees-begin\nworktrees-end\ndirty no\nhas no\n", Path::new("/w")).unwrap();
        assert!(f.bare && f.dst.is_none() && f.dirty.is_none());
        assert!(parse_facts("gitdir /x\nbare\n", Path::new("/w")).is_err());
    }

    /// The sentinels are whole lines where they belong: a ref or a worktree path ending in
    /// `-end` (or `refs-begin`) is a fact, and the linked worktree's branch stays readable.
    #[test]
    fn facts_whose_names_look_like_sentinels_are_read_whole() {
        let out = "gitdir /w/.git\nnotbare\nformat sha1\nhead branch refs/heads/side\nrefs-begin\n1111111111111111111111111111111111111111 refs/heads/main\n2222222222222222222222222222222222222222 refs/heads/side-end\n3333333333333333333333333333333333333333 refs/heads/refs-begin\nrefs-end\ndst 1111111111111111111111111111111111111111\nworktrees-begin\nworktree /w\nHEAD 2222222222222222222222222222222222222222\nbranch refs/heads/side\n\nworktree /tmp/wt-end\nHEAD 1111111111111111111111111111111111111111\nbranch refs/heads/main\n\nworktree /tmp/refs-end\nHEAD 1111111111111111111111111111111111111111\nbranch refs/heads/main\n\nworktrees-end\ndirty no\nhas yes\n";
        let f = parse_facts(out, Path::new("/w")).unwrap();
        assert_eq!(f.tips.len(), 3, "{:?}", f.tips);
        assert_eq!(f.tips[2], ("3333333333333333333333333333333333333333".to_string(), "refs/heads/refs-begin".to_string()));
        assert_eq!(f.worktrees.len(), 3, "{:?}", f.worktrees);
        assert_eq!((f.worktrees[1].path.as_path(), f.worktrees[1].branch.as_deref()), (Path::new("/tmp/wt-end"), Some("main")));
        assert_eq!(f.worktrees[2].branch.as_deref(), Some("main"));
        assert_eq!(f.dirty, None);
        // A section that never ends was cut: not facts.
        for (s, what) in [("refs", "refs"), ("worktrees", "worktrees")] {
            let out = format!("gitdir /w\nnotbare\nformat sha1\n{s}-begin\n1111111111111111111111111111111111111111 refs/heads/main\n");
            assert!(parse_facts(&out, Path::new("/w")).unwrap_err().contains(&format!("{what} were not listed whole")), "{s}");
        }
        // The sentinels are only looked for outside a section: inside one, they are content.
        let out = "gitdir /w\nnotbare\nformat sha1\nrefs-begin\n1111111111111111111111111111111111111111 refs/heads/main\nworktrees-begin\n2222222222222222222222222222222222222222 refs/heads/x\nrefs-end\nworktrees-begin\nworktree /w\n\nworktrees-end\ndirty no\nhas no\n";
        let f = parse_facts(out, Path::new("/w")).unwrap();
        assert_eq!(f.tips.len(), 2, "{:?}", f.tips);
        assert_eq!(f.worktrees.len(), 1);
    }

    #[test]
    fn refused_lines_keep_the_receiving_sides_reasons() {
        for l in ["! [remote rejected] refs/hostside/x -> main (Could not update working tree to new HEAD)", "error: Untracked working tree file 'x' would be overwritten by merge.", "remote: error: Working directory has unstaged changes", "remote: error: refusing to update checked out branch: refs/heads/main"] {
            assert!(refused_line(l), "{l}");
        }
        for l in ["To .", "remote: no way", "hint: See the 'Note about fast-forwards'", "error", ""] {
            assert!(!refused_line(l), "{l}");
        }
    }

    #[test]
    fn bundles_carry_the_commit_and_not_the_bases() {
        let (t, repo) = local_repo(4);
        let head = repo.run(["rev-parse", "HEAD"]).unwrap().trim().to_string();
        let base = repo.run(["rev-parse", "HEAD~2"]).unwrap().trim().to_string();
        let tmp = TempDir::new("bundle").unwrap();
        let b = make_bundle(&repo.dir, &head, std::slice::from_ref(&base), tmp.path()).unwrap();
        let text = String::from_utf8_lossy(&b[..b.len().min(400)]).into_owned();
        assert!(text.starts_with("# v2 git bundle") && text.contains(&format!("-{base} ")) && text.contains(&format!("{head} HEAD")), "{text}");
        let h = crate::git::bundle::bundle_header(&b[..]).unwrap();
        assert_eq!((h.prerequisites.len(), h.head.as_str()), (1, head.as_str()));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(tmp.path().join("x.bundle")).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(tmp.path().join("repo.git/objects/info/alternates")).unwrap().permissions().mode() & 0o777, 0o600);
        // No bases: the whole history.
        let tmp2 = TempDir::new("bundle").unwrap();
        let b = make_bundle(&repo.dir, &head, &[], tmp2.path()).unwrap();
        let h = crate::git::bundle::bundle_header(&b[..]).unwrap();
        assert!(h.prerequisites.is_empty());
        let has = has_commits(&repo, &[head.clone(), "0".repeat(40)]).unwrap();
        assert_eq!(has.into_iter().collect::<Vec<_>>(), vec![head]);
        drop(t);
    }

    #[test]
    fn the_shallow_tarball_is_foremans_shape() {
        let (t, repo) = local_repo(5);
        let head = repo.run(["rev-parse", "HEAD"]).unwrap().trim().to_string();
        let tmp = TempDir::new("tarball").unwrap();
        let gz = make_shallow_tarball(&repo.dir, &head, 2, "main", tmp.path()).unwrap();
        let out = tmp.path().join("out");
        sandbox::untar_gz(&gz, &out).unwrap();
        assert_eq!(std::fs::read_to_string(out.join(".git/HEAD")).unwrap().trim(), "ref: refs/heads/main");
        assert_eq!(std::fs::read_to_string(out.join(".git/shallow")).unwrap().trim(), repo.run(["rev-parse", "HEAD~2"]).unwrap().trim());
        let objects: Vec<_> = std::fs::read_dir(out.join(".git/objects")).unwrap().filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n != "info" && n != "pack").collect();
        assert!(!objects.is_empty() || out.join(".git/objects/pack").read_dir().unwrap().count() >= 1);
        let cfg = std::fs::read_to_string(out.join(".git/config")).unwrap();
        assert!(cfg.contains("bare = false") && !cfg.contains("worktree"), "{cfg}");
        drop(t);
    }
}
