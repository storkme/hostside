//! HS-125: the git of a create from a commit id (`hostsided::rules::GitSource::steps`), run by
//! a real git against local repositories as the guest runs it, so that what is checked out and
//! what history is there is asserted, not only the arguments (`tests/broker.rs` checks those
//! against the fake runner, which runs nothing). No guest and no network: the upstream is a
//! repository under a temporary directory, reached over `file://`, which takes the fetch path
//! (`upload-pack`) a remote takes. Every test skips, with a note, where git is missing.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use hostsided::rules::GitSource;

/// A directory under the machine's temporary one, removed when dropped.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!("hostsided-git-commit-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// An upstream repository of `n` commits on `main`, the commit `i` (from 0) adding `f{i}`:
/// `ids` oldest first. Of git's default object format, or of `sha256`.
struct Upstream {
    dir: PathBuf,
    ids: Vec<String>,
}

impl Upstream {
    fn new(root: &Path, format: Option<&str>, n: usize) -> Self {
        let dir = root.join("up");
        std::fs::create_dir_all(&dir).unwrap();
        let mut init = vec!["init", "-q", "-b", "main"];
        if let Some(f) = format {
            init.extend(["--object-format", f]);
        }
        git(&dir, &init);
        let mut ids = Vec::new();
        for i in 0..n {
            std::fs::write(dir.join(format!("f{i}")), format!("content {i}\n")).unwrap();
            git(&dir, &["add", "-A"]);
            git(&dir, &["commit", "-q", "-m", &format!("commit {i}")]);
            ids.push(out(&git(&dir, &["rev-parse", "HEAD"])));
        }
        Self { dir, ids }
    }

    fn url(&self) -> String {
        format!("file://{}", self.dir.display())
    }
}

/// The guest's git: no environment of the host's, an identity for a commit, no config of the
/// host's. Fails the test when the command does.
fn git(dir: &Path, args: &[&str]) -> Output {
    let mut c = Command::new("git");
    c.args(["-c", "user.name=t", "-c", "user.email=t@localhost", "-C"]).arg(dir).args(args);
    c.env_clear().env("PATH", std::env::var_os("PATH").unwrap()).env("HOME", "/nonexistent").env("GIT_CONFIG_NOSYSTEM", "1").env("GIT_TERMINAL_PROMPT", "0");
    let o = c.output().unwrap();
    assert!(o.status.success(), "git {} in {}: {}", args.join(" "), dir.display(), String::from_utf8_lossy(&o.stderr));
    o
}

/// A git run whose failure is what is looked for: its exit code and stderr.
fn try_git(dir: &Path, args: &[&str]) -> (Option<i64>, String) {
    let mut c = Command::new("git");
    c.args(["-C"]).arg(dir).args(args);
    c.env_clear().env("PATH", std::env::var_os("PATH").unwrap()).env("HOME", "/nonexistent").env("GIT_CONFIG_NOSYSTEM", "1").env("GIT_TERMINAL_PROMPT", "0");
    let o = c.output().unwrap();
    (o.status.code().map(i64::from), String::from_utf8_lossy(&o.stderr).into_owned())
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).trim_end().to_string()
}

/// Where a create makes the repository, made and empty as the broker leaves it for git.
fn sandbox(root: &Path) -> PathBuf {
    let dir = root.join("sb");
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A git command as the broker sends it to the guest, run here: its exit code and stderr.
fn try_argv(argv: &[String]) -> (Option<i64>, String) {
    assert_eq!(argv[0], "git");
    let mut c = Command::new("git");
    c.args(&argv[1..]);
    c.env_clear().env("PATH", std::env::var_os("PATH").unwrap()).env("HOME", "/nonexistent").env("GIT_CONFIG_NOSYSTEM", "1").env("GIT_TERMINAL_PROMPT", "0");
    let o = c.output().unwrap();
    (o.status.code().map(i64::from), String::from_utf8_lossy(&o.stderr).into_owned())
}

/// The create's git steps, as the broker runs them (`api.rs`): each in turn, the first that
/// fails ends it, and its exit code and stderr are the create's (`broker_clone_failed`).
fn create(dir: &Path, up: &Upstream, revision: &str, depth: u64) -> Result<(), (Option<i64>, String)> {
    let source = GitSource { url: up.url(), depth, revision: Some(revision.to_string()) };
    for argv in source.steps(dir.to_str().unwrap()) {
        let (code, stderr) = try_argv(&argv);
        if code != Some(0) {
            return Err((code, stderr));
        }
    }
    Ok(())
}

fn skipping() -> bool {
    let missing = Command::new("git").arg("--version").env_clear().env("PATH", std::env::var_os("PATH").unwrap()).output().map(|o| !o.status.success()).unwrap_or(true);
    if missing {
        eprintln!("skipping: git is not installed");
    }
    missing
}

/// The shape of a repository made from a commit: HEAD on `id`, detached; `depth` commits of
/// history, shallow, the commit behind the last one the boundary (its parent missing); no ref;
/// `origin` as a clone sets it; the working tree the commit's, clean; no submodule.
fn assert_made_from(dir: &Path, up: &Upstream, i: usize, depth: usize) {
    let id = &up.ids[i];
    assert_eq!(out(&git(dir, &["rev-parse", "HEAD"])), *id);
    assert_eq!(out(&git(dir, &["rev-parse", "--show-object-format"])), out(&git(&up.dir, &["rev-parse", "--show-object-format"])));
    assert_ne!(try_git(dir, &["symbolic-ref", "-q", "HEAD"]).0, Some(0), "HEAD is detached");
    assert_eq!(std::fs::read_to_string(dir.join(".git/HEAD")).unwrap(), format!("{id}\n"));
    assert_eq!(out(&git(dir, &["rev-list", "--count", "HEAD"])), depth.to_string());
    let behind = (depth - 1).to_string();
    assert_eq!(out(&git(dir, &["rev-parse", &format!("HEAD~{behind}")])), up.ids[i + 1 - depth], "the boundary commit is there");
    assert_ne!(try_git(dir, &["rev-parse", "--verify", "-q", &format!("HEAD~{depth}")]).0, Some(0), "nothing behind the boundary");
    assert_eq!(out(&git(dir, &["rev-parse", "--is-shallow-repository"])), "true");
    let shallow = std::fs::read_to_string(dir.join(".git/shallow")).unwrap();
    assert_eq!(shallow, format!("{}\n", up.ids[i + 1 - depth]));
    assert_eq!(out(&git(dir, &["for-each-ref"])), "", "no ref: no branch was named, no tag follows");
    assert_eq!(out(&git(dir, &["config", "remote.origin.url"])), up.url());
    assert_eq!(out(&git(dir, &["config", "remote.origin.fetch"])), "+refs/heads/*:refs/remotes/origin/*");
    assert_eq!(out(&git(dir, &["status", "--porcelain"])), "", "the working tree is the commit's");
    assert!(!dir.join(".git/modules").exists(), "no submodule");
    for j in 0..=i {
        assert_eq!(std::fs::read_to_string(dir.join(format!("f{j}"))).unwrap(), format!("content {j}\n"));
    }
    assert!(!dir.join(format!("f{}", i + 1)).exists(), "no file of a later commit");
}

#[test]
fn a_commit_that_is_not_the_tip_is_checked_out_with_depth_commits_behind_it() {
    if skipping() {
        return;
    }
    let tmp = TempDir::new();
    let up = Upstream::new(tmp.path(), None, 5);
    git(&up.dir, &["tag", "v3", &up.ids[2]]);
    git(&up.dir, &["tag", "-m", "a4", "a4", &up.ids[3]]);
    // Not the tip, two deep: c3 and c2, and c1 is missing (its tag notwithstanding).
    let sb = sandbox(tmp.path());
    create(&sb, &up, &up.ids[2], 2).unwrap();
    assert_made_from(&sb, &up, 2, 2);
    // Deeper than one step needs, from the tip: three commits, and the boundary at c3.
    let sb = sandbox(&tmp.path().join("deeper"));
    create(&sb, &up, &up.ids[4], 3).unwrap();
    assert_made_from(&sb, &up, 4, 3);
    // The default depth: the commit alone, a boundary of its own.
    let sb = sandbox(&tmp.path().join("alone"));
    create(&sb, &up, &up.ids[1], 1).unwrap();
    assert_made_from(&sb, &up, 1, 1);
    // Uppercase digits are the same id to git.
    let sb = sandbox(&tmp.path().join("upper"));
    create(&sb, &up, &up.ids[2].to_uppercase(), 2).unwrap();
    assert_eq!(out(&git(&sb, &["rev-parse", "HEAD"])), up.ids[2]);
}

#[test]
fn a_64_digit_id_makes_a_sha256_repository_and_fetches_from_one() {
    if skipping() {
        return;
    }
    let tmp = TempDir::new();
    let up = Upstream::new(tmp.path(), Some("sha256"), 3);
    assert_eq!(up.ids[0].len(), 64);
    let sb = sandbox(tmp.path());
    create(&sb, &up, &up.ids[1], 2).unwrap();
    assert_made_from(&sb, &up, 1, 2);
    assert_eq!(out(&git(&sb, &["rev-parse", "--show-object-format"])), "sha256");
    // A 40-digit id is a sha1 repository's: against a sha256 one, git refuses by name and
    // nothing is checked out.
    let sb = sandbox(&tmp.path().join("sha1"));
    let e = create(&sb, &up, &"0123456789abcdef0123456789abcdef01234567".to_string(), 1).unwrap_err();
    assert_eq!((e.0, e.1.contains("mismatched algorithms: client sha1; server sha256")), (Some(128), true), "{}", e.1);
    assert_ne!(try_git(&sb, &["rev-parse", "--verify", "-q", "HEAD"]).0, Some(0));
}

#[test]
fn a_commit_the_server_does_not_give_ends_the_create_with_gits_words_and_nothing_checked_out() {
    if skipping() {
        return;
    }
    let tmp = TempDir::new();
    let up = Upstream::new(tmp.path(), None, 3);
    // A branch and a tag whose names are a full id's shape: taken as the id, which no commit
    // has, and upload-pack says so. The steps after the fetch never run: HEAD is on no commit,
    // and the directory holds git's `.git` alone.
    git(&up.dir, &["branch", &"2".repeat(40)]);
    git(&up.dir, &["tag", &"1".repeat(40)]);
    for (n, rev) in ["0".repeat(40), "1".repeat(40), "2".repeat(40)].iter().enumerate() {
        let sb = sandbox(&tmp.path().join(format!("missing{n}")));
        let e = create(&sb, &up, rev, 1).unwrap_err();
        assert_eq!(e.0, Some(128), "{}", e.1);
        assert!(e.1.contains(&format!("not our ref {rev}")), "{}", e.1);
        assert_ne!(try_git(&sb, &["rev-parse", "--verify", "-q", "HEAD"]).0, Some(0), "nothing was switched to");
        let mut entries: Vec<String> = std::fs::read_dir(&sb).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        entries.sort();
        assert_eq!(entries, [".git"]);
        assert_eq!(out(&git(&sb, &["config", "remote.origin.url"])), up.url(), "the steps before it ran");
    }
}

#[test]
fn an_abbreviated_id_is_cloned_as_a_name_which_git_refuses_and_the_refusal_names_the_way_out() {
    if skipping() {
        return;
    }
    let tmp = TempDir::new();
    let up = Upstream::new(tmp.path(), None, 3);
    // A short id is not a full one (`GitSource::commit_id` is `None`), so it is a name to
    // `clone --branch`, and no branch or tag has it: git's refusal, exit 128.
    let short = &up.ids[2][..7];
    let source = GitSource { url: up.url(), depth: 1, revision: Some(short.to_string()) };
    assert!(source.commit_id().is_none());
    let sb = sandbox(tmp.path());
    let steps = source.steps(sb.to_str().unwrap());
    assert_eq!(steps.len(), 1, "the clone alone");
    let (code, stderr) = try_argv(&steps[0]);
    assert_eq!(code, Some(128));
    assert!(stderr.contains(&format!("Remote branch {short} not found in upstream origin")), "{stderr}");
    assert!(!sb.join(".git").exists(), "a failed clone leaves nothing");
    // What the broker's refusal then says (`api.rs` adds it to `broker_clone_failed`).
    let hint = hostsided::rules::abbreviated_hint(short).unwrap();
    assert!(hint.contains("full id"), "{hint}");
    assert_eq!(hostsided::rules::abbreviated_hint(&up.ids[2]), None, "a full id needs no hint");
}
