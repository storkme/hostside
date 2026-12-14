//! The local repository: finding it, and running git there with none of the
//! caller's configuration, environment or hooks (I2).

use std::ffi::OsStr;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The oldest git these commands run on: `GIT_CONFIG_GLOBAL` came in 2.32.
pub const MIN_GIT: (u32, u32) = (2, 32);

/// A git command run in `dir`, with the caller's `GIT_*` variables removed,
/// no global or system configuration, no hooks, no prompt and no stdin.
pub fn git(dir: &Path) -> Command {
    let mut c = Command::new("git");
    c.current_dir(dir);
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("GIT_") {
            c.env_remove(&k);
        }
    }
    c.env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["-c", "core.hooksPath=/dev/null"])
        .stdin(Stdio::null());
    c
}

/// A git command that failed: what was run, its exit and the end of stderr.
#[derive(Debug)]
pub struct GitError {
    pub args: Vec<String>,
    pub code: Option<i32>,
    pub stderr: String,
}

impl std::fmt::Display for GitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let code = self.code.map_or("a signal".to_string(), |c| c.to_string());
        write!(f, "git {} ended with {}: {}", self.args.join(" "), code, self.stderr.trim_end())
    }
}

/// Runs `git ARGS` in `dir` and returns its stdout, or the failure.
pub fn run<I, S>(dir: &Path, args: I) -> Result<String, GitError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let args: Vec<_> = args.into_iter().map(|a| a.as_ref().to_os_string()).collect();
    let shown: Vec<String> = args.iter().map(|a| a.to_string_lossy().into_owned()).collect();
    let out = git(dir).args(&args).stderr(Stdio::piped()).output().map_err(|e| GitError {
        args: shown.clone(),
        code: None,
        stderr: format!("could not run git: {e}"),
    })?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        let tail: String = err.chars().rev().take(2048).collect::<Vec<_>>().into_iter().rev().collect();
        Err(GitError { args: shown, code: out.status.code(), stderr: tail })
    }
}

/// `git version 2.43.0` or `git version 2.39.3 (Apple Git-145)` → (2, 39).
pub fn parse_version(s: &str) -> Option<(u32, u32)> {
    let v = s.trim().strip_prefix("git version ")?;
    let mut it = v.split(|c: char| !c.is_ascii_digit());
    Some((it.next()?.parse().ok()?, it.next()?.parse().ok()?))
}

/// Refuses a git older than `MIN_GIT`, naming the version found.
pub fn check_version(dir: &Path) -> Result<(), String> {
    let out = run(dir, ["--version"]).map_err(|e| e.to_string())?;
    match parse_version(&out) {
        Some(v) if v >= MIN_GIT => Ok(()),
        Some((a, b)) => Err(format!(
            "git {a}.{b} is too old: hostside git needs {}.{} or later",
            MIN_GIT.0, MIN_GIT.1
        )),
        None => Err(format!("cannot read git's version from {:?}", out.trim())),
    }
}

/// The local repository the commands work on (`-C PATH`, else the current
/// directory). Paths come from git itself, so a linked worktree works.
#[derive(Debug, Clone)]
pub struct LocalRepo {
    /// Where git is run: `-C PATH` or the current directory.
    pub dir: PathBuf,
    /// `git rev-parse --git-common-dir`, absolute: refs and objects live here.
    pub common_dir: PathBuf,
    /// `git rev-parse --git-path objects`, absolute.
    pub objects: PathBuf,
    pub bare: bool,
}

impl LocalRepo {
    /// Finds the repository at `dir`; refuses a non-repository and SHA-256.
    pub fn discover(dir: &Path) -> Result<LocalRepo, String> {
        // git is run in `dir`: a missing one would read as git itself missing.
        if !dir.is_dir() {
            return Err(format!("{} is not a directory (-C)", dir.display()));
        }
        check_version(dir)?;
        let out = run(
            dir,
            [
                "rev-parse",
                "--path-format=absolute",
                "--git-common-dir",
                "--git-path",
                "objects",
                "--is-bare-repository",
                "--show-object-format",
            ],
        )
        .map_err(|e| format!("{} is not a git repository ({})", dir.display(), e.stderr.trim_end()))?;
        let l: Vec<&str> = out.lines().collect();
        if l.len() != 4 {
            return Err(format!("unexpected answer from git rev-parse: {out:?}"));
        }
        if l[3] != "sha1" {
            return Err(format!("the local repository uses {}: not supported yet", l[3]));
        }
        Ok(LocalRepo {
            dir: dir.to_path_buf(),
            common_dir: PathBuf::from(l[0]),
            objects: PathBuf::from(l[1]),
            bare: l[2] == "true",
        })
    }

    /// Runs `git ARGS` in this repository.
    pub fn run<I, S>(&self, args: I) -> Result<String, GitError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        run(&self.dir, args)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_missing_directory_is_named_not_taken_for_git_missing() {
        let e = LocalRepo::discover(Path::new("/nonexistent/hostside-test")).unwrap_err();
        assert!(e.contains("/nonexistent/hostside-test is not a directory"), "{e}");
    }

    use super::*;

    #[test]
    fn versions() {
        assert_eq!(parse_version("git version 2.43.0\n"), Some((2, 43)));
        assert_eq!(parse_version("git version 2.39.3 (Apple Git-145)"), Some((2, 39)));
        assert_eq!(parse_version("git version 2.32.0.windows.1"), Some((2, 32)));
        assert_eq!(parse_version("hg 6"), None);
        assert!((2, 31) < MIN_GIT && (2, 32) >= MIN_GIT && (3, 0) > MIN_GIT);
    }

    #[test]
    fn discovers_a_repository_and_refuses_a_directory() {
        let t = std::env::temp_dir().join(format!("hs-git-local-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&t);
        std::fs::create_dir_all(t.join("plain")).unwrap();
        run(&t, ["init", "-q", "repo"]).unwrap();
        let r = LocalRepo::discover(&t.join("repo")).unwrap();
        assert!(!r.bare && r.objects.ends_with("objects") && r.common_dir.is_absolute());
        // A directory outside any repository: GIT_CEILING_DIRECTORIES keeps git
        // from finding one above the temp dir.
        let e = Command::new("git")
            .current_dir(t.join("plain"))
            .env("GIT_CEILING_DIRECTORIES", &t)
            .args(["rev-parse", "--git-dir"])
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(!e.success());
        std::fs::remove_dir_all(&t).unwrap();
    }
}

pub fn has_commits(repo: &LocalRepo, shas: &[String]) -> Result<HashSet<String>, String> {
    if shas.is_empty() {
        return Ok(HashSet::new());
    }
    use std::io::Write;
    let mut c = git(&repo.dir);
    c.args(["cat-file", "--batch-check=%(objectname) %(objecttype)"]).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    let mut child = c.spawn().map_err(|e| format!("could not run git: {e}"))?;
    let out = std::thread::scope(|s| {
        let mut sin = child.stdin.take().unwrap();
        s.spawn(move || {
            for sha in shas {
                if writeln!(sin, "{sha}").is_err() {
                    break;
                }
            }
        });
        // The writer's handle closes with its thread; git then sees the end of its input.
        child.wait_with_output().map_err(|e| format!("git cat-file: {e}"))
    })?;
    if !out.status.success() {
        return Err(format!("git cat-file --batch-check ended with {}: {}", out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stderr).trim_end()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).lines().filter_map(|l| {
        let (sha, kind) = l.split_once(' ')?;
        (kind == "commit").then(|| sha.to_string())
    }).collect())
}
