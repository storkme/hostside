//! The refspecs of `hostside git push` and `hostside git fetch` (SCOPE.md, *Push* and
//! *Fetch*: one table each), parsed and validated before anything is sent.
//!
//! Push takes nothing or `HEAD` (the current branch, under its own name), a local branch
//! (under its own name, `refs/heads/<name>` too), or `<src>:<branch>` where `<src>` is anything
//! git resolves to a commit and `<branch>` names a branch of the sandbox's repository. Fetch
//! takes `[+][<src>][:<dst>]`. Both refuse what their table refuses, with the table's words; where
//! git itself decides (a name matching more than one ref, a branch name's shape, a refspec with
//! whitespace around it), git is asked or followed, through [`Refs`].

use crate::git::local::{LocalRepo, GitError};

/// What the parsers ask of a repository (the local one): git decides each.
pub trait Refs {
    /// The refs a short name can mean to git (`refs/<name>`, `refs/heads/<name>`,
    /// `refs/tags/<name>`, `refs/remotes/<name>`, `refs/remotes/<name>/HEAD`), in git's
    /// order: the ones that exist.
    fn matching(&self, name: &str) -> Result<Vec<String>, String>;
    /// The commit `<rev>` is (`<rev>^{commit}`), or `None` when it is none.
    fn commit(&self, rev: &str) -> Result<Option<String>, String>;
    /// Whether the sandbox could have a branch so named (`git check-ref-format
    /// refs/heads/<name>`): git's words when not.
    fn branch_ok(&self, name: &str) -> Result<(), String>;
    /// The branch `HEAD` is on, without `refs/heads/`; `None` when detached.
    fn current_branch(&self) -> Result<Option<String>, String>;
}

fn git_err(e: GitError) -> String {
    e.to_string()
}

impl Refs for LocalRepo {
    fn matching(&self, name: &str) -> Result<Vec<String>, String> {
        let pats = [format!("refs/{name}"), format!("refs/tags/{name}"), format!("refs/heads/{name}"), format!("refs/remotes/{name}"), format!("refs/remotes/{name}/HEAD")];
        let out = self.run(["for-each-ref", "--format=%(refname)"]).map_err(git_err)?;
        let have: Vec<&str> = out.lines().collect();
        Ok(pats.iter().filter(|p| have.contains(&p.as_str())).cloned().collect())
    }

    fn commit(&self, rev: &str) -> Result<Option<String>, String> {
        // `--verify -q` prints nothing and ends with 1 when the rev is none; 128 is git's word on it.
        match self.run(["rev-parse", "--verify", "-q", &format!("{rev}^{{commit}}")]) {
            Ok(s) => Ok(Some(s.trim().to_string())),
            Err(GitError { code: Some(1), .. }) => Ok(None),
            Err(e) => Err(git_err(e)),
        }
    }

    fn branch_ok(&self, name: &str) -> Result<(), String> {
        // `git check-ref-format` says nothing when it refuses.
        self.run(["check-ref-format", &format!("refs/heads/{name}")]).map(|_| ()).map_err(|_| "git check-ref-format refuses it".to_string())
    }

    fn current_branch(&self) -> Result<Option<String>, String> {
        match self.run(["symbolic-ref", "-q", "HEAD"]) {
            Ok(s) => Ok(s.trim().strip_prefix("refs/heads/").map(String::from)),
            Err(GitError { code: Some(1), .. }) => Ok(None),
            Err(e) => Err(git_err(e)),
        }
    }
}

/// A push refspec, parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PushSpec {
    /// Nothing, or `HEAD`: the current branch, to a branch of the same name.
    Current,
    /// A local branch alone: to a branch of the same name.
    Branch(String),
    /// `<src>:<branch>`.
    To { src: String, dst: String },
}

/// The forced push, refused everywhere the same way.
pub const FORCED: &str = "a forced push is not supported: it would discard the sandbox's commits";

/// An explicit refspec that is empty, or has whitespace around it: git refuses both
/// (`invalid refspec`), and neither is a name's part; `what` says what the command takes.
fn whole<'a>(arg: &'a str, what: &str) -> Result<&'a str, String> {
    if arg.trim().is_empty() {
        return Err(format!("`{arg:?}` is an empty refspec: {what}"));
    }
    if arg.trim() != arg {
        return Err(format!("`{arg:?}` is not a refspec (whitespace around it is no name's part, and git refuses it too): {what}"));
    }
    Ok(arg)
}

/// Parses a push refspec (SCOPE.md, *Push*'s table), refusing as the table does.
pub fn parse_push(refs: &dyn Refs, arg: Option<&str>, force: bool) -> Result<PushSpec, String> {
    if force {
        return Err(FORCED.into());
    }
    let Some(arg) = arg else {
        return Ok(PushSpec::Current);
    };
    let arg = whole(arg, "nothing (the current branch, under its own name), `HEAD`, a branch or `<src>:<branch>`")?;
    let (src, dst) = match arg.split_once(':') {
        None => (arg, None),
        Some(("", dst)) => return Err(format!("`:{dst}` would delete the sandbox's branch {dst}: hostside does not delete branches there")),
        Some((src, "")) => return Err(format!("`{src}:` names no sandbox branch: `{src}:<branch>` pushes to one")),
        Some((src, dst)) => (src, Some(dst)),
    };
    if src.starts_with('+') {
        return Err(FORCED.into());
    }
    // `refs/heads/<name>` is accepted where a branch is named; any other `refs/` is not.
    let dst = match dst {
        None => None,
        Some(d) => {
            let d = whole(d, "a branch is `refs/heads/<name>` or `<name>`")?;
            Some(if let Some(n) = d.strip_prefix("refs/heads/") {
                if n.is_empty() {
                    return Err("`refs/heads/` alone names no branch".into());
                }
                n.to_string()
            } else if d.starts_with("refs/") {
                return Err(format!("`{d}` is not a branch: a sandbox branch is `refs/heads/<name>`: `{src}:<name>` pushes to it"));
            } else {
                d.to_string()
            })
        }
    };
    if let Some(d) = &dst {
        refs.branch_ok(d).map_err(|e| format!("`{d}` is not a branch name: {e}"))?;
    }
    match dst {
        None => match src {
            "HEAD" => Ok(PushSpec::Current),
            // A full refname alone: a branch's under its own name, as git takes it; any other
            // ref (a tag's, a remote's, `refs/stash`) is no branch and needs a destination.
            s if s.starts_with("refs/") => {
                if let Some(n) = s.strip_prefix("refs/heads/") {
                    if n.is_empty() {
                        return Err("`refs/heads/` alone names no branch".into());
                    }
                    refs.branch_ok(n).map_err(|e| format!("`{s}` is not a branch name: {e}"))?;
                    return Ok(PushSpec::Branch(n.to_string()));
                }
                Err(format!("`{s}` is not a local branch: a sandbox branch is `refs/heads/<name>`; `{s}:<branch>` pushes its commit to one"))
            }
            _ => {
                let m = refs.matching(src)?;
                match m.len() {
                    0 => Err(format!("`{src}` is not a branch here: give a destination, `{src}:<branch>`")),
                    1 if m[0].starts_with("refs/heads/") => Ok(PushSpec::Branch(m[0].strip_prefix("refs/heads/").unwrap_or(&m[0]).to_string())),
                    1 if m[0].starts_with("refs/tags/") => {
                        let t = m[0].strip_prefix("refs/tags/").unwrap_or(&m[0]);
                        Err(format!("`{src}` is a tag: tags are not pushed; `{t}:<branch>` pushes its commit to a sandbox branch"))
                    }
                    1 => Err(format!("`{src}` is a remote-tracking ref, not a branch: give a destination, `{src}:<branch>`")),
                    _ => Err(format!("`{src}` matches more than one ref ({})", m.join(", "))),
                }
            }
        },
        Some(dst) => {
            // As git: a name that means more than one ref is refused, with a destination or without.
            let m = refs.matching(src)?;
            if m.len() > 1 {
                return Err(format!("`{src}` matches more than one ref ({})", m.join(", ")));
            }
            Ok(PushSpec::To { src: src.to_string(), dst })
        }
    }
}

/// A push refspec resolved against the local repository: the commit and the sandbox's branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pushed {
    pub commit: String,
    /// The sandbox's branch, without `refs/heads/`.
    pub branch: String,
}

/// Resolves a parsed push refspec: the commit `<src>` is, and the sandbox's branch.
pub fn resolve_push(refs: &dyn Refs, spec: &PushSpec) -> Result<Pushed, String> {
    let (rev, branch, current) = match spec {
        PushSpec::Current => (None, None, true),
        PushSpec::Branch(name) => (Some(format!("refs/heads/{name}")), Some(name.clone()), false),
        PushSpec::To { src, dst } => (Some(src.clone()), Some(dst.clone()), false),
    };
    let (commit, branch) = if current {
        let b = refs.current_branch()?.ok_or_else(|| "HEAD is not on a branch here; `hostside git push BOX HEAD:<branch>` pushes it".to_string())?;
        let c = refs.commit("HEAD")?.ok_or_else(|| format!("the current branch {b} has no commit yet: nothing to push"))?;
        (c, b)
    } else {
        let r = rev.unwrap_or_default();
        let c = match refs.commit(&r)? {
            Some(c) => c,
            None if r.starts_with("refs/heads/") => return Err(format!("there is no branch {r} here")),
            None => {
                // A tree or a blob peels to no commit: git's word on the rev.
                return Err(format!("`{r}` is not a commit in the local repository"));
            }
        };
        (c, branch.unwrap_or_default())
    };
    Ok(Pushed { commit, branch })
}

/// A fetch refspec, parsed: `[+][<src>][:<dst>]` (SCOPE.md, *Fetch*'s table). `<src>` is a
/// branch of the sandbox (`refs/heads/<name>` too) or `HEAD` (`None`: its `HEAD`, which
/// `:dst` asks for too, as git's fetch); `<dst>` a local branch (`refs/heads/<name>` too).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fetch {
    /// `+` or `--force`: moved even when not a fast-forward.
    pub force: bool,
    /// The sandbox's branch; `None` is its `HEAD`.
    pub src: Option<String>,
    /// The local branch; `None` is `hostside/<box>`.
    pub dst: Option<String>,
}

/// Parses a fetch refspec, refusing as the table does. Both names are validated as branch
/// names (`refs.check_ref_format`), through `refs`; tags are no branches, on either side.
pub fn parse_fetch(refs: &dyn Refs, arg: Option<&str>, force: bool) -> Result<Fetch, String> {
    let mut force = force;
    let mut src = None;
    let mut dst = None;
    if let Some(arg) = arg {
        let arg = whole(arg, "`hostside git fetch BOX` alone fetches its HEAD, or `<branch>`, `HEAD`, `[<branch>:]<local>`")?;
        let mut s = arg;
        if let Some(rest) = s.strip_prefix('+') {
            force = true;
            s = rest;
        }
        let (a, b) = match s.split_once(':') {
            None => (Some(s), None),
            Some((a, "")) => return Err(format!("`{arg}` names no local branch: `{a}:<local>` fetches into one")),
            Some(("", b)) => (None, Some(b)),
            Some((a, b)) => (Some(a), Some(b)),
        };
        // A branch of the sandbox, by name or in full; `HEAD` is its head, not a branch.
        src = match a {
            None | Some("HEAD") => None,
            Some(a) => Some(branch(refs, a, "branch of the sandbox", "a branch name (of the sandbox)")?),
        };
        if let Some(b) = b {
            dst = Some(branch(refs, b, "local branch", "a local branch name")?);
        }
    }
    Ok(Fetch { force, src, dst })
}

/// A branch's name for one side of a fetch refspec: short, or `refs/heads/<name>` made short.
/// Any other `refs/` is a ref of another kind; the shape is git's (`check-ref-format`).
fn branch(refs: &dyn Refs, n: &str, what: &str, bad: &str) -> Result<String, String> {
    match n.strip_prefix("refs/heads/") {
        Some("") => Err(format!("`refs/heads/` alone names no {what}")),
        Some(short) => refs.branch_ok(short).map(|_| short.to_string()).map_err(|e| format!("`{n}` is not {bad}: {e}")),
        None if n.starts_with("refs/") => Err(format!("`{n}` is not a {what}: it is a ref of another kind")),
        None => refs.branch_ok(n).map(|_| n.to_string()).map_err(|e| format!("`{n}` is not {bad}: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A repository with a branch `main`, a branch `feature`, tags `v1` (lightweight) and
    /// `vt` (annotated), a branch and a tag both named `dup`, and `refs/remotes/origin/main`.
    fn repo() -> (std::path::PathBuf, LocalRepo) {
        let dir = std::env::temp_dir().join(format!("hs-refspec-{}-{:x}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let id = ["-c", "user.name=t", "-c", "user.email=t@localhost"];
        let commit = |msg: &str| {
            let mut c = crate::git::local::git(&dir);
            c.args(id).args(["commit", "-q", "--allow-empty", "-m", msg]);
            let out = c.output().unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        };
        crate::git::local::run(&dir, ["init", "-q", "-b", "main"]).unwrap();
        commit("one");
        commit("two");
        crate::git::local::run(&dir, ["branch", "feature"]).unwrap();
        crate::git::local::run(&dir, ["tag", "v1"]).unwrap();
        crate::git::local::run(&dir, ["-c", "user.name=t", "-c", "user.email=t@localhost", "tag", "-a", "vt", "-m", "t"]).unwrap();
        crate::git::local::run(&dir, ["branch", "dup"]).unwrap();
        crate::git::local::run(&dir, ["tag", "dup"]).unwrap();
        crate::git::local::run(&dir, ["update-ref", "refs/remotes/origin/main", "main"]).unwrap();
        let r = LocalRepo::discover(&dir).unwrap();
        (dir, r)
    }

    fn err(r: &(std::path::PathBuf, LocalRepo), arg: Option<&str>) -> String {
        parse_push(&r.1, arg, false).err().expect("refused")
    }

    #[test]
    fn nothing_and_head_are_the_current_branch() {
        let r = repo();
        let head = r.1.run(["rev-parse", "HEAD"]).unwrap().trim().to_string();
        for a in [None, Some("HEAD")] {
            assert_eq!(parse_push(&r.1, a, false).unwrap(), PushSpec::Current);
            let p = resolve_push(&r.1, &PushSpec::Current).unwrap();
            assert_eq!((p.commit.as_str(), p.branch.as_str()), (head.as_str(), "main"));
        }
        // An explicit empty or whitespace refspec is no default: git refuses it too.
        for a in ["", "  ", "\t"] {
            assert!(parse_push(&r.1, Some(a), false).unwrap_err().contains("is an empty refspec"), "{a:?}");
        }
        assert!(parse_push(&r.1, Some(" main"), false).unwrap_err().contains("is not a refspec (whitespace"));
        r.1.run(["checkout", "-q", "--detach", "HEAD"]).unwrap();
        assert!(parse_push(&r.1, None, false).unwrap() == PushSpec::Current);
        assert!(resolve_push(&r.1, &PushSpec::Current).unwrap_err().contains("HEAD is not on a branch"));
        std::fs::remove_dir_all(&r.0).unwrap();
    }

    #[test]
    fn a_branch_alone_goes_under_its_name_and_in_full_too() {
        let r = repo();
        assert_eq!(parse_push(&r.1, Some("feature"), false).unwrap(), PushSpec::Branch("feature".into()));
        // As git (`git push . refs/heads/feature`): a branch's full name alone is the branch.
        assert_eq!(parse_push(&r.1, Some("refs/heads/feature"), false).unwrap(), PushSpec::Branch("feature".into()));
        // Any other ref alone is no branch: it needs a destination, and has one there.
        r.1.run(["update-ref", "refs/stash", "main"]).unwrap();
        assert!(err(&r, Some("refs/stash")).contains("`refs/stash` is not a local branch: a sandbox branch is `refs/heads/<name>`; `refs/stash:<branch>` pushes its commit to one"));
        assert!(err(&r, Some("refs/heads/")).contains("`refs/heads/` alone names no branch"));
        assert!(err(&r, Some("refs/heads/a..b")).contains("`refs/heads/a..b` is not a branch name: git check-ref-format refuses it"));
        assert_eq!(parse_push(&r.1, Some("refs/stash:feature"), false).unwrap(), PushSpec::To { src: "refs/stash".into(), dst: "feature".into() });
        assert_eq!(parse_push(&r.1, Some("refs/heads/main:refs/heads/feature"), false).unwrap(), PushSpec::To { src: "refs/heads/main".into(), dst: "feature".into() });
        let p = resolve_push(&r.1, &PushSpec::Branch("feature".into())).unwrap();
        assert_eq!(p.commit, r.1.run(["rev-parse", "feature"]).unwrap().trim());
        std::fs::remove_dir_all(&r.0).unwrap();
    }

    #[test]
    fn an_ambiguous_name_is_refused_naming_the_refs() {
        let r = repo();
        assert!(err(&r, Some("dup")).contains("`dup` matches more than one ref (refs/tags/dup, refs/heads/dup)"));
        // With a destination too, as git: `src refspec dup matches more than one`.
        assert!(err(&r, Some("dup:feature")).contains("`dup` matches more than one ref (refs/tags/dup, refs/heads/dup)"));
        // The full names are not ambiguous.
        assert_eq!(parse_push(&r.1, Some("refs/heads/dup:feature"), false).unwrap(), PushSpec::To { src: "refs/heads/dup".into(), dst: "feature".into() });
        std::fs::remove_dir_all(&r.0).unwrap();
    }

    #[test]
    fn a_tag_or_any_other_rev_alone_needs_a_destination() {
        let r = repo();
        assert!(err(&r, Some("v1")).contains("`v1` is a tag: tags are not pushed; `v1:<branch>` pushes its commit"));
        assert!(err(&r, Some("vt")).contains("`vt` is a tag"));
        let head = r.1.run(["rev-parse", "HEAD"]).unwrap().trim().to_string();
        assert!(err(&r, Some("HEAD~1")).contains("`HEAD~1` is not a branch here: give a destination, `HEAD~1:<branch>`"));
        assert!(err(&r, Some("origin/main")).contains("`origin/main` is a remote-tracking ref, not a branch: give a destination"));
        assert!(err(&r, Some(&head)).contains("is not a branch here: give a destination"));
        // With a destination, each is a commit.
        for s in ["v1", "vt", "HEAD~1", "origin/main", head.as_str()] {
            assert_eq!(parse_push(&r.1, Some(&format!("{s}:feature")), false).unwrap(), PushSpec::To { src: s.into(), dst: "feature".into() }, "{s}");
            assert!(resolve_push(&r.1, &PushSpec::To { src: s.into(), dst: "feature".into() }).is_ok(), "{s}");
        }
        std::fs::remove_dir_all(&r.0).unwrap();
    }

    #[test]
    fn a_destination_is_a_branch_name_refs_heads_included() {
        let r = repo();
        assert_eq!(parse_push(&r.1, Some("main:refs/heads/feature"), false).unwrap(), PushSpec::To { src: "main".into(), dst: "feature".into() });
        assert!(parse_push(&r.1, Some("main:feature/x"), false).is_ok());
        for d in ["refs/tags/x", "refs/remotes/x", "refs/x"] {
            assert!(err(&r, Some(&format!("main:{d}"))).contains(&format!("`{d}` is not a branch: a sandbox branch is `refs/heads/<name>`")), "{d}");
        }
        for d in ["@{-1}", "a..b", "x.lock", "a b", "feature/"] {
            assert!(err(&r, Some(&format!("main:{d}"))).contains(&format!("`{d}` is not a branch name: git check-ref-format refuses it")), "{d}");
        }
        assert!(err(&r, Some("main:")).contains("`main:` names no sandbox branch"));
        // A tree is no commit.
        assert!(resolve_push(&r.1, &PushSpec::To { src: "HEAD^{tree}".into(), dst: "feature".into() }).unwrap_err().contains("is not a commit"));
        assert!(resolve_push(&r.1, &PushSpec::To { src: "nosuch".into(), dst: "feature".into() }).unwrap_err().contains("`nosuch` is not a commit"));
        assert!(resolve_push(&r.1, &PushSpec::Branch("nosuch".into())).unwrap_err().contains("there is no branch refs/heads/nosuch"));
        std::fs::remove_dir_all(&r.0).unwrap();
    }

    #[test]
    fn a_delete_and_a_force_are_refused() {
        let r = repo();
        assert!(err(&r, Some(":main")).contains("would delete the sandbox's branch main"));
        for a in [Some("+main:main"), Some("+main"), Some("main:main")] {
            let e = parse_push(&r.1, a, true).err().unwrap();
            assert_eq!(e, FORCED);
        }
        assert_eq!(parse_push(&r.1, Some("+main"), false).err().unwrap(), FORCED);
        std::fs::remove_dir_all(&r.0).unwrap();
    }

    #[test]
    fn fetch_refspecs() {
        let r = repo();
        assert_eq!(parse_fetch(&r.1, None, false).unwrap(), Fetch { force: false, src: None, dst: None });
        assert_eq!(parse_fetch(&r.1, Some("main"), false).unwrap(), Fetch { force: false, src: Some("main".into()), dst: None });
        assert_eq!(parse_fetch(&r.1, Some("refs/heads/main"), false).unwrap(), Fetch { force: false, src: Some("main".into()), dst: None });
        assert_eq!(parse_fetch(&r.1, Some("+main:refs/heads/x/y"), false).unwrap(), Fetch { force: true, src: Some("main".into()), dst: Some("x/y".into()) });
        assert_eq!(parse_fetch(&r.1, Some("refs/heads/main:refs/heads/x/y"), false).unwrap(), Fetch { force: false, src: Some("main".into()), dst: Some("x/y".into()) });
        assert_eq!(parse_fetch(&r.1, Some("main"), true).unwrap().force, true);
        // `HEAD` is the sandbox's head, not a branch; `:dst` asks for it too, as git's fetch.
        assert_eq!(parse_fetch(&r.1, Some("HEAD"), false).unwrap(), Fetch { force: false, src: None, dst: None });
        assert_eq!(parse_fetch(&r.1, Some("HEAD:x"), false).unwrap(), Fetch { force: false, src: None, dst: Some("x".into()) });
        assert_eq!(parse_fetch(&r.1, Some(":x"), false).unwrap(), Fetch { force: false, src: None, dst: Some("x".into()) });
        assert_eq!(parse_fetch(&r.1, Some("+:x"), false).unwrap(), Fetch { force: true, src: None, dst: Some("x".into()) });
        // Tags are no branches, on either side; nor are other kinds of ref.
        assert!(parse_fetch(&r.1, Some("refs/tags/v1"), false).unwrap_err().contains("`refs/tags/v1` is not a branch of the sandbox: it is a ref of another kind"));
        assert!(parse_fetch(&r.1, Some("refs/tags/v1:x"), false).unwrap_err().contains("`refs/tags/v1` is not a branch of the sandbox"));
        assert!(parse_fetch(&r.1, Some("main:refs/tags/x"), false).unwrap_err().contains("`refs/tags/x` is not a local branch: it is a ref of another kind"));
        assert!(parse_fetch(&r.1, Some("main:refs/remotes/o/x"), false).unwrap_err().contains("is not a local branch: it is a ref of another kind"));
        assert!(parse_fetch(&r.1, Some("refs/heads/"), false).unwrap_err().contains("`refs/heads/` alone names no branch of the sandbox"));
        assert!(parse_fetch(&r.1, Some("main:refs/heads/"), false).unwrap_err().contains("`refs/heads/` alone names no local branch"));
        // Shapes git refuses.
        assert!(parse_fetch(&r.1, Some("a..b"), false).unwrap_err().contains("`a..b` is not a branch name (of the sandbox): git check-ref-format refuses it"));
        assert!(parse_fetch(&r.1, Some("refs/heads/a..b:x"), false).unwrap_err().contains("`refs/heads/a..b` is not a branch name (of the sandbox)"));
        assert!(parse_fetch(&r.1, Some("main:x.lock"), false).unwrap_err().contains("`x.lock` is not a local branch name"));
        assert!(parse_fetch(&r.1, Some("main:"), false).unwrap_err().contains("`main:` names no local branch: `main:<local>` fetches into one"));
        for a in ["", "  "] {
            assert!(parse_fetch(&r.1, Some(a), false).unwrap_err().contains("is an empty refspec"), "{a:?}");
            assert!(parse_push(&r.1, Some(a), false).unwrap_err().contains("is an empty refspec"), "{a:?}");
        }
        assert!(parse_fetch(&r.1, Some("main "), false).unwrap_err().contains("is not a refspec (whitespace"));
        assert!(parse_push(&r.1, Some("main:feature "), false).unwrap_err().contains("is not a refspec (whitespace"));
        std::fs::remove_dir_all(&r.0).unwrap();
    }
}
