//! Which project's `up` built an environment, so that another project whose environment has the
//! same name does not build over it (HS-295). A record that is missing, unreadable or of an
//! environment since replaced or deleted tells nothing, and `up` goes on.
//!
//! One line each in `environments-built` of hostside's state, kept as `made` keeps its own.

use crate::made::{self, Line};
use crate::own;
use serde_json::Value;
use std::path::{Path, PathBuf};

/// The most root commits kept; a repository with more is told by its git directory alone.
const MOST_ROOTS: usize = 16;

#[derive(Clone, PartialEq, Debug)]
struct Entry {
    /// The host's digest, and the environment there: its name, and the build's number and time,
    /// which tell it from every other build (a host begun again counts from 1).
    host: String,
    name: String,
    build: u64,
    built_ms: u64,
    /// The builder: its git directory's digest, its checkout's path (escaped, to be printed)
    /// and its root commits (none when they are not known).
    git_dir: String,
    top: String,
    roots: Vec<String>,
}

impl Line for Entry {
    fn parse(line: &[u8]) -> Option<Entry> {
        let (host, name, build, built_ms, git_dir, top, roots) = serde_json::from_slice(line).ok()?;
        Some(Entry { host, name, build, built_ms, git_dir, top, roots })
    }

    fn written(&self) -> String {
        serde_json::json!([self.host, self.name, self.build, self.built_ms, self.git_dir, self.top, self.roots]).to_string() + "\n"
    }
}

/// The project `up` runs in, on one host.
pub struct Project {
    record: Option<PathBuf>,
    host: String,
    git_dir: String,
    top: String,
    /// `None` when they cannot be known (a shallow clone); empty in a repository with no commit.
    roots: Option<Vec<String>>,
}

impl Project {
    /// `git` runs a git command in `top`. A repository's worktrees share its git directory, and
    /// its clones, wherever they are, its root commits.
    pub fn new(top: &Path, host: &Path, git: impl Fn(&[&str]) -> Option<String>) -> Project {
        let top = std::fs::canonicalize(top).unwrap_or_else(|_| top.into());
        let git_dir = git(&["rev-parse", "--git-common-dir"]).and_then(|d| std::fs::canonicalize(top.join(d)).ok());
        // The oldest commit of a shallow clone is not the repository's. All refs: a clone may
        // have another branch checked out, of another root.
        let whole = git(&["rev-parse", "--is-shallow-repository"]).as_deref() == Some("false");
        let roots = whole.then(|| git(&["--no-replace-objects", "rev-list", "--max-parents=0", "--all"])).flatten();
        let roots = roots.map(|r| r.lines().map(String::from).collect::<Vec<_>>()).filter(|r| r.len() <= MOST_ROOTS);
        Project { record: own::state_file("environments-built").ok(), host: made::digest(host), git_dir: made::digest(git_dir.as_deref().unwrap_or(&top)), top: own::escaped_path(&top), roots }
    }

    fn is_builder(&self, e: &Entry) -> bool {
        let Some(roots) = &self.roots else { return true };
        // Nothing known of either: taken for the same, as a wrong refusal is worse.
        self.git_dir == e.git_dir || e.roots.is_empty() || e.roots.iter().any(|r| roots.contains(r))
    }

    /// The path of the other project that built `env`, an environment as the host has it now.
    pub fn other(&self, env: &Value) -> Option<String> {
        let all = made::read::<Entry>(self.record.as_deref()?)?;
        let e = all.iter().find(|e| e.host == self.host && is(env, e))?;
        // Written escaped; again for what else a changed file may hold.
        (!self.is_builder(e)).then(|| hostside_frame::escape_terminal(&e.top))
    }

    /// Records that this project's `up` ended its build step with `env`: as its builder, unless
    /// one is recorded (then nothing was built now).
    pub fn record(&self, env: &Value) {
        let (Some(path), Some(name), Some(build), Some(built_ms)) = (&self.record, env["name"].as_str(), env["build"].as_u64(), env["built_ms"].as_u64()) else { return };
        let new = Entry { host: self.host.clone(), name: name.into(), build, built_ms, git_dir: self.git_dir.clone(), top: self.top.clone(), roots: self.roots.clone().unwrap_or_default() };
        let _ = made::change::<Entry>(path, |all| {
            if !all.iter().any(|e| e.host == new.host && is(env, e)) {
                // Another project's line stays: of two `up`s at once the last to write here may
                // not be the last that built.
                all.retain(|e| (&e.host, &e.name, &e.git_dir) != (&new.host, &new.name, &new.git_dir));
                all.push(new);
            }
        });
    }
}

/// Whether `env` is the build that `e` recorded.
fn is(env: &Value, e: &Entry) -> bool {
    env["name"].as_str() == Some(&e.name) && env["build"].as_u64() == Some(e.build) && env["built_ms"].as_u64() == Some(e.built_ms)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn entry(git_dir: &str, roots: &[&str]) -> Entry {
        Entry { host: "h".into(), name: "dev".into(), build: 3, built_ms: 7, git_dir: git_dir.into(), top: "/a".into(), roots: roots.iter().map(|r| r.to_string()).collect() }
    }

    #[test]
    fn a_project_is_its_git_directory_or_a_root_commit_in_common() {
        let p = |roots: Option<&[&str]>| Project { record: None, host: "h".into(), git_dir: "g".into(), top: "/b".into(), roots: roots.map(|r| r.iter().map(|r| r.to_string()).collect()) };
        for (roots, e, same) in [
            (Some(&["r"][..]), entry("g", &["s"]), true),
            (Some(&["r", "s"]), entry("x", &["s"]), true),
            (Some(&["r"]), entry("x", &["s"]), false),
            // No commit here, and one there: not a clone of it.
            (Some(&[]), entry("x", &["s"]), false),
            // Not known, on either side.
            (None, entry("x", &["s"]), true),
            (Some(&["r"]), entry("x", &[]), true),
        ] {
            assert_eq!(p(roots).is_builder(&e), same, "{roots:?} {e:?}");
        }
    }

    #[test]
    fn of_two_projects_at_once_the_last_that_built_is_known_whoever_wrote_last() {
        let d = std::env::temp_dir().join(format!("built-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let p = |n: &str| Project { record: Some(d.join("environments-built")), host: "h".into(), git_dir: n.into(), top: format!("/{n}"), roots: Some(vec![n.into()]) };
        let env = |build: u64| json!({"name": "dev", "build": build, "built_ms": 7});
        p("b").record(&env(2));
        p("a").record(&env(1));
        assert_eq!((p("a").other(&env(2)), p("b").other(&env(2))), (Some("/b".into()), None));
        // A build already recorded keeps its builder, and a project's own earlier line goes.
        p("a").record(&env(2));
        p("b").record(&env(3));
        assert_eq!(p("a").other(&env(3)), Some("/b".into()));
        assert_eq!(made::read::<Entry>(&d.join("environments-built")).unwrap().iter().map(|e| e.build).collect::<Vec<_>>(), [1, 3]);
    }

    #[test]
    fn a_line_reads_back_and_is_of_one_build() {
        let e = entry("g", &["r", "s"]);
        assert_eq!(Entry::parse(e.written().trim_end().as_bytes()).unwrap(), e);
        assert!(is(&json!({"name": "dev", "build": 3, "built_ms": 7}), &e));
        for other in [json!({"name": "dev", "build": 4, "built_ms": 7}), json!({"name": "dev", "build": 3, "built_ms": 8}), json!({"name": "web", "build": 3, "built_ms": 7}), json!({})] {
            assert!(!is(&other, &e), "{other}");
        }
    }
}
