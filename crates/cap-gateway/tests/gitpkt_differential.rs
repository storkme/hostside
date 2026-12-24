//! A differential between `gitpkt::parse_push` / `judge_push` and a real
//! `git receive-pack --stateless-rpc`, on the same bytes (written by the review
//! of Stages 2 to 4). `DIFF_TRIES=100000`
//! runs a longer search.
//!
//! For every generated body the gateway would send on (parsed and judged allowed under
//! an open policy), the body is fed to a fresh copy of a host repository, and every ref
//! that changed must be one the gateway saw a command for, changed to that command's new
//! id. A ref that changed and that the gateway did not judge is a parser differential.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command as Proc, Stdio};

use hostside_gateway::gitpkt::{self, Command, PushPolicy};

fn git(dir: Option<&Path>) -> Proc {
    let mut g = Proc::new("git");
    g.env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1");
    g.env("GIT_AUTHOR_NAME", "a").env("GIT_AUTHOR_EMAIL", "a@a").env("GIT_COMMITTER_NAME", "a").env("GIT_COMMITTER_EMAIL", "a@a");
    g.env("GIT_AUTHOR_DATE", "1700000000 +0000").env("GIT_COMMITTER_DATE", "1700000000 +0000");
    if let Some(d) = dir {
        g.arg("-C").arg(d);
    }
    g
}

fn run(mut c: Proc) -> String {
    let out = c.stderr(Stdio::inherit()).output().unwrap();
    assert!(out.status.success(), "{c:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

struct Rig {
    _dir: tempfile::TempDir,
    template: PathBuf,
    scratch: PathBuf,
    c1: String,
    c2: String,
    pack_c2: Vec<u8>,
    /// The host keeps each ref in a file of its name, and this disk (a Mac's) takes `Main` for `main`.
    folds_case: bool,
}

fn rig(symref: bool) -> Rig {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    run({
        let mut g = git(None);
        g.args(["init", "-q"]).arg(&src);
        g
    });
    std::fs::write(src.join("f"), "one\n").unwrap();
    run({
        let mut g = git(Some(&src));
        g.args(["add", "f"]);
        g
    });
    run({
        let mut g = git(Some(&src));
        g.args(["commit", "-q", "-m", "one"]);
        g
    });
    let c1 = run({
        let mut g = git(Some(&src));
        g.args(["rev-parse", "HEAD"]);
        g
    });
    std::fs::write(src.join("f"), "two\n").unwrap();
    run({
        let mut g = git(Some(&src));
        g.args(["commit", "-q", "-am", "two"]);
        g
    });
    let c2 = run({
        let mut g = git(Some(&src));
        g.args(["rev-parse", "HEAD"]);
        g
    });
    // The host: has c1 only; main and bot/existing at c1, tag v1 at c1.
    let template = dir.path().join("host.git");
    run({
        let mut g = git(None);
        g.args(["init", "-q", "--bare"]).arg(&template);
        g
    });
    run({
        let mut g = git(Some(&src));
        g.arg("push").arg("-q").arg(&template).arg(format!("{c1}:refs/heads/main")).arg(format!("{c1}:refs/heads/bot/existing")).arg(format!("{c1}:refs/tags/v1"));
        g
    });
    if symref {
        run({
            let mut g = git(Some(&template));
            g.args(["symbolic-ref", "refs/heads/bot/alias", "refs/heads/main"]);
            g
        });
    }
    // A thin-free pack holding c2 (and what c1 lacks of it).
    let mut po = git(Some(&src));
    po.args(["pack-objects", "--stdout", "--revs", "-q"]).stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut child = po.spawn().unwrap();
    writeln!(child.stdin.take().unwrap(), "{c2}\n^{c1}").unwrap();
    let pack_c2 = child.wait_with_output().unwrap().stdout;
    assert!(pack_c2.starts_with(b"PACK"));
    let scratch = dir.path().join("scratch.git");
    let folds_case = template.join("refs/heads/MAIN").exists();
    Rig { _dir: dir, template, scratch, c1, c2, pack_c2, folds_case }
}

/// Refs of a repository: name -> (oid, symref target if any).
fn refs(repo: &Path) -> std::collections::BTreeMap<String, String> {
    let out = run({
        let mut g = git(Some(repo));
        g.args(["for-each-ref", "--format=%(refname) %(objectname) %(symref)"]);
        g
    });
    out.lines().filter(|l| !l.is_empty()).map(|l| {
        let (n, rest) = l.split_once(' ').unwrap();
        (n.to_string(), rest.trim().to_string())
    }).collect()
}

fn receive(rig: &Rig, body: &[u8]) -> (std::collections::BTreeMap<String, String>, Vec<u8>) {
    let _ = std::fs::remove_dir_all(&rig.scratch);
    assert!(Proc::new("cp").arg("-a").arg(&rig.template).arg(&rig.scratch).status().unwrap().success());
    let mut g = git(None);
    g.args(["-c", "receive.autogc=false", "receive-pack", "--stateless-rpc"]).arg(&rig.scratch);
    g.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    let mut child = g.spawn().unwrap();
    let _ = child.stdin.take().unwrap().write_all(body);
    let out = child.wait_with_output().unwrap().stdout;
    (refs(&rig.scratch), out)
}

fn open() -> PushPolicy {
    PushPolicy { branch_prefix: None, allow_tags: true, tag_prefix: None, allow_delete: true, allow_update_existing: true, protected_refs: vec![] }
}

fn bot() -> PushPolicy {
    PushPolicy { branch_prefix: Some("bot/".into()), allow_tags: false, tag_prefix: None, allow_delete: true, allow_update_existing: true, protected_refs: vec!["refs/heads/main".into(), "refs/heads/master".into()] }
}

fn pkt(data: &[u8]) -> Vec<u8> {
    let mut v = format!("{:04x}", data.len() + 4).into_bytes();
    v.extend_from_slice(data);
    v
}

/// Every ref that changed between `before` and `after` must be named by one command, and be at its new id.
fn differential(before: &std::collections::BTreeMap<String, String>, after: &std::collections::BTreeMap<String, String>, cmds: &[Command]) -> Option<String> {
    let names: std::collections::BTreeSet<&String> = before.keys().chain(after.keys()).collect();
    for n in names {
        let (b, a) = (before.get(n), after.get(n));
        if b == a {
            continue;
        }
        let Some(c) = cmds.iter().find(|c| &c.refname == n) else {
            return Some(format!("{n} changed ({b:?} -> {a:?}) and no command named it; commands: {cmds:?}"));
        };
        let new_oid = a.map(|v| v.split(' ').next().unwrap().to_string());
        let want = if c.is_delete() { None } else { Some(c.new.clone()) };
        if new_oid != want {
            return Some(format!("{n} is {new_oid:?}, the command said {want:?}"));
        }
    }
    None
}

struct Rng(u64);
impl Rng {
    fn next(&mut self, below: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % below as u64) as usize
    }
    fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.next(xs.len())]
    }
}

/// A structured random push: shallow lines, a few commands with odd names and
/// capability lists, a terminator, and a tail.
fn generate(r: &mut Rng, rig: &Rig) -> Vec<u8> {
    let z = "0".repeat(40);
    let ids = [z.as_str(), rig.c1.as_str(), rig.c2.as_str()];
    let names = [
        "refs/heads/bot/x", "refs/heads/bot/y", "refs/heads/bot/existing", "refs/heads/bot/alias", "refs/heads/main", "refs/heads/Main",
        "refs/tags/v1", "refs/tags/v2", "refs/heads/bot/x/", "refs/heads/bot//x", "refs/heads/bot/x.lock", "HEAD", "refs/heads/bot/x\n",
        "refs/heads/bot/x refs/heads/main", "refs/heads/bot/x\trefs/heads/main", "refs/heads/bot/x\rrefs/heads/main", "refs/heads/bot/x\x0b",
        "refs/heads/bot/x\nrefs/heads/main", "refs/heads/bot/z", "refs/heads/bot/HEAD", "refs/heads/bot/@", "refs/heads/bot/-x",
    ];
    let caps = [
        "", "report-status", " report-status-v2 side-band-64k quiet atomic object-format=sha1 agent=git/2.43.0", "report-status\n",
        "atomic", "push-options", "agent=a\tpush-options", "report-status\0x", "quiet\n\n", "delete-refs ofs-delta", "session-id=abc",
        "object-format=sha256", "report-status\r",
    ];
    let mut body = Vec::new();
    for _ in 0..r.next(3).saturating_sub(1) {
        let nl = if r.next(2) == 0 { "\n" } else { "" };
        body.extend(pkt(format!("shallow {}{nl}", r.pick(&ids[1..])).as_bytes()));
    }
    let n = 1 + r.next(3);
    for i in 0..n {
        let mut old = r.pick(&ids).to_string();
        let mut new = r.pick(&ids).to_string();
        if r.next(20) == 0 {
            old = old.to_uppercase();
        }
        if r.next(20) == 0 {
            new = new.to_uppercase();
        }
        let mut name = *r.pick(&names);
        // On such a disk git itself moves `main` for a push to `Main`, which is the host's doing
        // and no difference in what the two read. That a rule for `main` holds for `Main`
        // too is `gitpkt`'s own test.
        if rig.folds_case && name == "refs/heads/Main" {
            name = "refs/heads/bot/Main";
        }
        let mut line = format!("{old} {new} {name}").into_bytes();
        if i == 0 || r.next(10) == 0 {
            line.push(0);
            line.extend_from_slice(r.pick(&caps).as_bytes());
        }
        match r.next(4) {
            0 => line.push(b'\n'),
            1 if r.next(4) == 0 => line.extend_from_slice(b"\n\n"),
            _ => {}
        }
        body.extend(pkt(&line));
        if r.next(25) == 0 {
            body.extend_from_slice(r.pick(&[b"0001".as_slice(), b"0004", b"0000"]));
        }
    }
    body.extend_from_slice(r.pick(&[b"0000".as_slice(), b"0000", b"0000", b"0001", b"0002"]));
    match r.next(6) {
        0 => {}
        1 => {
            body.extend_from_slice(b"0007opt0000");
            body.extend_from_slice(&rig.pack_c2);
        }
        2 => {
            body.extend_from_slice(&rig.pack_c2);
            body.extend_from_slice(b"0000");
        }
        _ => body.extend_from_slice(&rig.pack_c2),
    }
    // Sometimes one byte damaged anywhere in the command section.
    if r.next(3) == 0 {
        let at = r.next(body.len().clamp(1, 400));
        body[at] = r.next(256) as u8;
    }
    body
}

#[test]
fn generated_pushes_git_and_the_gateway_agree_on() {
    if Proc::new("git").arg("--version").output().is_err() {
        return;
    }
    let rig = rig(false);
    let before = refs(&rig.template);
    let mut r = Rng(0x2545_f491_4f6c_dd1d);
    let (mut sent, mut problems) = (0, Vec::new());
    let tries: usize = std::env::var("DIFF_TRIES").ok().and_then(|s| s.parse().ok()).unwrap_or(4000);
    for _ in 0..tries {
        let body = generate(&mut r, &rig);
        let Ok(cmds) = gitpkt::parse_push(&body) else { continue };
        if gitpkt::judge_push(&cmds, &open()).is_err() {
            continue;
        }
        sent += 1;
        let (after, _) = receive(&rig, &body);
        if let Some(p) = differential(&before, &after, &cmds) {
            problems.push((p, String::from_utf8_lossy(&body[..body.len().min(300)]).into_owned()));
        }
    }
    eprintln!("{sent} bodies sent on and compared");
    assert!(problems.is_empty(), "{problems:#?}");
    assert!(sent > 50, "{sent}");
}

/// A known weakness (docs/cap.md): a host-side symbolic ref under the allowed
/// prefix writes through to its target. The gateway judges names; it cannot see
/// symrefs. GitHub lets no one make one but HEAD.
#[test]
fn a_symref_under_the_prefix_writes_its_target() {
    if Proc::new("git").arg("--version").output().is_err() {
        return;
    }
    let rig = rig(true);
    let before = refs(&rig.template);
    let line = format!("{} {} refs/heads/bot/alias\0report-status\n", rig.c1, rig.c2);
    let mut body = pkt(line.as_bytes());
    body.extend_from_slice(b"0000");
    body.extend_from_slice(&rig.pack_c2);
    let cmds = gitpkt::parse_push(&body).unwrap();
    assert_eq!(gitpkt::judge_push(&cmds, &bot()), Ok(()), "the gateway allows it");
    let (after, report) = receive(&rig, &body);
    eprintln!("report: {:?}", String::from_utf8_lossy(&report));
    eprintln!("before {before:?}\nafter {after:?}");
    // Documents the behaviour: main moved, though no command named it.
    assert_eq!(after.get("refs/heads/main").map(|v| v.split(' ').next().unwrap().to_string()), Some(rig.c2.clone()), "main moved through the symref");
    assert!(differential(&before, &after, &cmds).is_some());
}

/// K-19 as the host sees it: a "create" (old = 0) of a ref that exists passes a
/// create-only policy and is refused by receive-pack, which checks the claim.
#[test]
fn a_false_create_of_an_existing_ref_is_refused_by_the_host() {
    if Proc::new("git").arg("--version").output().is_err() {
        return;
    }
    let rig = rig(false);
    let z = "0".repeat(40);
    let create_only = PushPolicy { allow_update_existing: false, allow_delete: false, ..bot() };
    let mut body = pkt(format!("{z} {} refs/heads/bot/existing\0report-status\n", rig.c2).as_bytes());
    body.extend_from_slice(b"0000");
    body.extend_from_slice(&rig.pack_c2);
    let cmds = gitpkt::parse_push(&body).unwrap();
    assert_eq!(gitpkt::judge_push(&cmds, &create_only), Ok(()));
    let (after, _) = receive(&rig, &body);
    assert_eq!(after.get("refs/heads/bot/existing").map(String::as_str), Some(rig.c1.as_str()), "the host refused the false create");
}
