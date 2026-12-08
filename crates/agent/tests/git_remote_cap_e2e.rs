//! End to end: real `git` → `git-remote-cap` → a stand-in for the capability
//! gateway → `git http-backend` over a bare repository (`R-19`).
//!
//! The gateway's Git side is not built yet, so the stand-in below plays it: a
//! thread-a-connection HTTP/1.1 server on a Unix socket that takes exactly
//! the routes the gateway will take (`/call/git.fetch/<owner>/<repo>/…` and
//! `/call/git.push/<owner>/<repo>/…`), refuses what the gateway will refuse
//! (a `Git-Protocol` header, an encoding, a wrong query or content type, a
//! body over the limit), runs `git http-backend` as CGI, and answers chunked.
//! It can also cut a fetch response short and refuse a capability, which is
//! what a revoke, a size limit and a missing grant look like from the guest.
//!
//! Every test skips, with a note, where `git` or `git-http-backend` is missing.

use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const HELPER: &str = env!("CARGO_BIN_EXE_git-remote-cap");
const URL: &str = "cap::github/test-org/test-repo";
const FETCH_BODY_MAX: usize = 2 << 20;
const PUSH_BODY_MAX: usize = 16 << 20;

// ---------------------------------------------------------------------------
// The stand-in gateway
// ---------------------------------------------------------------------------

/// What the stand-in does to the calls it serves.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Fault {
    None,
    /// Stop a `git-upload-pack` response after this many body bytes and
    /// close the connection: a revoke, or a size limit, mid-pack.
    CutUploadPackAfter(u64),
    /// Send a `git-upload-pack` response whole but for the chunked body's
    /// terminator, and close: a cut that loses no byte of the pack.
    CutUploadPackBeforeEnd,
    /// Refuse every `git.fetch` call: `403`, `Capability-Refusal: scope`.
    RefuseFetch,
    /// Refuse every `git.push` call the same way.
    RefusePush,
}

/// One call, as the stand-in saw it.
#[derive(Clone, Debug)]
struct Exchange {
    method: String,
    target: String,
    request_body: Vec<u8>,
    status: u16,
    /// Bytes of response body sent.
    response_bytes: u64,
}

struct Shared {
    root: PathBuf,
    fault: Mutex<Fault>,
    log: Mutex<Vec<Exchange>>,
}

struct Gateway {
    sock: PathBuf,
    shared: Arc<Shared>,
}

impl Gateway {
    fn start(dir: &Path) -> Gateway {
        let root = dir.join("upstream");
        fs::create_dir_all(&root).unwrap();
        let sock = dir.join("cap.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let shared = Arc::new(Shared { root, fault: Mutex::new(Fault::None), log: Mutex::new(Vec::new()) });
        let for_thread = Arc::clone(&shared);
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(stream) = conn else { break };
                let shared = Arc::clone(&for_thread);
                std::thread::spawn(move || serve(stream, &shared));
            }
        });
        Gateway { sock, shared }
    }

    fn set_fault(&self, fault: Fault) {
        *self.shared.fault.lock().unwrap() = fault;
    }

    /// The calls since the last time this was asked.
    fn take_log(&self) -> Vec<Exchange> {
        std::mem::take(&mut *self.shared.log.lock().unwrap())
    }
}

/// `[A-Za-z0-9._-]{1,128}`, and neither `.` nor `..`.
fn segment_ok(seg: &str) -> bool {
    !seg.is_empty()
        && seg.len() <= 128
        && seg != "."
        && seg != ".."
        && seg.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn serve(stream: UnixStream, shared: &Shared) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut head = Vec::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        if line == "\r\n" {
            break;
        }
        head.push(line.trim_end().to_string());
    }
    let Some(first) = head.first() else { return };
    let mut request_line = first.split(' ');
    let method = request_line.next().unwrap_or("").to_string();
    let target = request_line.next().unwrap_or("").to_string();
    let headers: Vec<(String, String)> = head[1..]
        .iter()
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let header = |name: &str| headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str());

    let length: Option<usize> = header("content-length").and_then(|v| v.parse().ok());
    let mut body = vec![0u8; length.unwrap_or(0).min(PUSH_BODY_MAX + 1)];
    if reader.read_exact(&mut body).is_err() {
        return;
    }
    let mut call = Exchange { method: method.clone(), target: target.clone(), request_body: body, status: 0, response_bytes: 0 };

    // What the gateway refuses before it looks at anything else.
    for forbidden in ["git-protocol", "content-encoding", "transfer-encoding"] {
        if header(forbidden).is_some() {
            return refuse(stream, shared, call, 400, "header", &format!("the {forbidden} header is not accepted"));
        }
    }
    let (path, query) = target.split_once('?').unwrap_or((&target, ""));
    let segments: Vec<&str> = path.split('/').collect();
    if segments.len() < 6 || !segments[0].is_empty() || segments[1] != "call" {
        return refuse(stream, shared, call, 404, "route", "no such route");
    }
    let (cap, owner, repo, rest) = (segments[2], segments[3], segments[4], segments[5..].join("/"));
    if !segment_ok(owner) || !segment_ok(repo) {
        return refuse(stream, shared, call, 400, "request", "owner and repo must be [A-Za-z0-9._-]{1,128}");
    }
    let fault = *shared.fault.lock().unwrap();
    if (cap == "git.fetch" && fault == Fault::RefuseFetch) || (cap == "git.push" && fault == Fault::RefusePush) {
        let message = format!("repository {owner}/{repo} is not in this grant's scope");
        return refuse(stream, shared, call, 403, "scope", &message);
    }
    let (content_type, body_max) = match (cap, method.as_str(), rest.as_str(), query) {
        ("git.fetch", "GET", "info/refs", "service=git-upload-pack") => (None, 0),
        ("git.fetch", "POST", "git-upload-pack", "") => (Some("application/x-git-upload-pack-request"), FETCH_BODY_MAX),
        ("git.push", "GET", "info/refs", "service=git-receive-pack") => (None, 0),
        ("git.push", "POST", "git-receive-pack", "") => (Some("application/x-git-receive-pack-request"), PUSH_BODY_MAX),
        _ => return refuse(stream, shared, call, 403, "route", "this capability does not take that call"),
    };
    if let Some(expected) = content_type {
        if header("content-type") != Some(expected) {
            return refuse(stream, shared, call, 400, "request", "wrong Content-Type");
        }
        match length {
            None => return refuse(stream, shared, call, 411, "request", "a Content-Length is required"),
            Some(n) if n >= body_max => return refuse(stream, shared, call, 413, "size", "the request body is too large"),
            Some(_) => {}
        }
    }

    // As the gateway will: at most one `.git` off, and lowercase.
    let repo = repo.strip_suffix(".git").unwrap_or(repo).to_ascii_lowercase();
    let owner = owner.to_ascii_lowercase();
    let mut cgi = Command::new("git");
    cgi.arg("http-backend").env_clear();
    no_maintenance(&mut cgi);
    cgi.env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_PROJECT_ROOT", shared.root.join(&owner))
        .env("GIT_HTTP_EXPORT_ALL", "1")
        .env("PATH_INFO", format!("/{repo}.git/{rest}"))
        .env("REQUEST_METHOD", &method)
        .env("QUERY_STRING", query)
        .env("REMOTE_USER", "guest")
        .env("REMOTE_ADDR", "localhost")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    if let Some(content_type) = content_type {
        cgi.env("CONTENT_TYPE", content_type).env("CONTENT_LENGTH", call.request_body.len().to_string());
    }
    let mut child = cgi.spawn().expect("git http-backend");
    let mut stdin = child.stdin.take().unwrap();
    let request_body = call.request_body.clone();
    let feeder = std::thread::spawn(move || {
        let _ = stdin.write_all(&request_body);
    });
    let mut out = BufReader::new(child.stdout.take().unwrap());

    // The CGI head: `Status:` if it is not 200, and the content type.
    let mut status = 200u16;
    let mut response_type = String::new();
    loop {
        let mut line = String::new();
        if out.read_line(&mut line).unwrap_or(0) == 0 || line.trim_end().is_empty() {
            break;
        }
        let Some((name, value)) = line.trim_end().split_once(':') else { continue };
        if name.eq_ignore_ascii_case("status") {
            status = value.trim().split(' ').next().and_then(|s| s.parse().ok()).unwrap_or(500);
        } else if name.eq_ignore_ascii_case("content-type") {
            response_type = value.trim().to_string();
        }
    }
    call.status = status;

    let mut stream = stream;
    let is_pack_response = cap == "git.fetch" && method == "POST" && status == 200;
    let cut_after = match fault {
        Fault::CutUploadPackAfter(n) if is_pack_response => Some(n),
        _ => None,
    };
    let _ = write!(
        stream,
        "HTTP/1.1 {status} X\r\nContent-Type: {response_type}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    );
    let mut buf = vec![0u8; 16 << 10];
    let mut cut = false;
    loop {
        let n = out.read(&mut buf).unwrap_or(0);
        if n == 0 {
            break;
        }
        if let Some(limit) = cut_after {
            if call.response_bytes + n as u64 > limit {
                // Announce the chunk, send a part of it, and go.
                let part = (limit - call.response_bytes) as usize;
                let _ = write!(stream, "{n:x}\r\n");
                let _ = stream.write_all(&buf[..part]);
                call.response_bytes += part as u64;
                cut = true;
                break;
            }
        }
        if write!(stream, "{n:x}\r\n").is_err() || stream.write_all(&buf[..n]).is_err() || stream.write_all(b"\r\n").is_err() {
            break; // the client went away
        }
        call.response_bytes += n as u64;
    }
    if cut {
        let _ = child.kill();
    }
    let _ = child.wait();
    let _ = feeder.join();
    cut |= fault == Fault::CutUploadPackBeforeEnd && is_pack_response;
    // The log first, the last bytes after: whoever saw the response end
    // finds the call in the log.
    shared.log.lock().unwrap().push(call);
    if !cut {
        let _ = stream.write_all(b"0\r\n\r\n");
    }
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

/// The gateway's own refusal: the status, `Capability-Refusal: <word>` and
/// a small JSON body.
fn refuse(mut stream: UnixStream, shared: &Shared, mut call: Exchange, status: u16, word: &str, message: &str) {
    let body = format!("{{\"error\": \"{word}\", \"message\": \"{message}\"}}");
    call.status = status;
    call.response_bytes = body.len() as u64;
    shared.log.lock().unwrap().push(call);
    let _ = write!(
        stream,
        "HTTP/1.1 {status} X\r\nCapability-Refusal: {word}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

// ---------------------------------------------------------------------------
// The test bed: an upstream bare repository, a seed work tree, and git
// ---------------------------------------------------------------------------

struct Bed {
    dir: PathBuf,
    gateway: Gateway,
    /// The bare repository behind `cap::github/test-org/test-repo`.
    bare: PathBuf,
    /// A work tree that pushes to `bare` by path: how upstream moves.
    seed: PathBuf,
    clock: AtomicU64,
}

impl Drop for Bed {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

/// `None`, and a note, where the tools these tests drive are missing.
fn bed(name: &str) -> Option<Bed> {
    let exec_path = Command::new("git").arg("--exec-path").output().ok().filter(|o| o.status.success());
    let backend = exec_path.map(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()).join("git-http-backend"));
    if !backend.is_some_and(|p| p.exists()) {
        eprintln!("skipping {name}: git or git-http-backend is not installed");
        return None;
    }
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!("hostside-grc-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let gateway = Gateway::start(&dir);
    let bare = gateway.shared.root.join("test-org").join("test-repo.git");
    let seed = dir.join("seed");
    let bed = Bed { dir, gateway, bare, seed, clock: AtomicU64::new(1_700_000_000) };

    // HEAD on a branch that is neither `master` nor `main`.
    bed.ok(&bed.dir, &["init", "-q", "--bare", "-b", "trunk", bed.bare.to_str().unwrap()]);
    bed.ok(&bed.bare, &["config", "http.receivepack", "true"]);
    bed.ok(&bed.dir, &["init", "-q", "-b", "trunk", "seed"]);
    Some(bed)
}

/// No maintenance behind a test's back. After a fetch, a pull, a commit or a
/// push received, Git may start `git maintenance run --auto`, detached: a
/// repack that goes on in the repository after the command has returned.
/// A test that then reads the repository (`git fsck`, a count of packed
/// objects, the pack directory's files) races with it: on the CI's Git
/// (2.56) `fsck` met a pack whose index was not there yet or already gone
/// (`packfile … index not opened`, once on a `.tmp-<pid>-pack-…` file, the
/// name `git repack` writes under), in a different test each time. The
/// settings reach every `git` a command starts, the helper's own included.
fn no_maintenance(cmd: &mut Command) {
    cmd.env("GIT_CONFIG_COUNT", "2")
        .env("GIT_CONFIG_KEY_0", "maintenance.auto")
        .env("GIT_CONFIG_VALUE_0", "false")
        .env("GIT_CONFIG_KEY_1", "gc.auto")
        .env("GIT_CONFIG_VALUE_1", "0");
}

impl Bed {
    /// `git` as a guest runs it: the built helper on `PATH`, the stand-in's
    /// socket, no configuration but the repository's own, a fixed identity.
    fn git(&self, cwd: &Path) -> Command {
        let helper_dir = Path::new(HELPER).parent().unwrap();
        let mut path = std::ffi::OsString::from(helper_dir);
        path.push(":");
        path.push(std::env::var_os("PATH").unwrap_or_default());
        let now = self.clock.fetch_add(60, Ordering::Relaxed);
        let mut cmd = Command::new("git");
        cmd.current_dir(cwd)
            .env_clear()
            .env("PATH", path)
            .env("HOME", &self.dir)
            .env("HOSTSIDE_CAP_SOCK", &self.gateway.sock)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.org")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.org")
            .env("GIT_AUTHOR_DATE", format!("{now} +0000"))
            .env("GIT_COMMITTER_DATE", format!("{now} +0000"))
            .stdin(Stdio::null());
        no_maintenance(&mut cmd);
        cmd
    }

    fn run(&self, cwd: &Path, args: &[&str]) -> Output {
        self.git(cwd).args(args).output().expect("run git")
    }

    /// Runs `git`, which must succeed; its standard output, trimmed.
    fn ok(&self, cwd: &Path, args: &[&str]) -> String {
        let out = self.run(cwd, args);
        assert!(
            out.status.success(),
            "git {args:?} failed ({}):\n{}\n{}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    /// Runs `git`, which must fail; its standard error.
    fn fails(&self, cwd: &Path, args: &[&str]) -> String {
        let out = self.run(cwd, args);
        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
        assert!(!out.status.success(), "git {args:?} should have failed:\n{stderr}");
        stderr
    }

    /// A commit in the seed work tree: one file written, the commit's id.
    fn commit(&self, file: &str, content: &[u8]) -> String {
        fs::write(self.seed.join(file), content).unwrap();
        self.ok(&self.seed, &["add", "--", file]);
        self.ok(&self.seed, &["commit", "-q", "-m", &format!("write {file}")]);
        self.ok(&self.seed, &["rev-parse", "HEAD"])
    }

    /// Moves upstream: pushes the seed's refs to the bare repository by path.
    fn publish(&self, refs: &[&str]) {
        let mut args = vec!["push", "-q", self.bare.to_str().unwrap()];
        args.extend_from_slice(refs);
        self.ok(&self.seed, &args);
    }

    fn clone_into(&self, name: &str, extra: &[&str]) -> PathBuf {
        let mut args = vec!["clone", "-q"];
        args.extend_from_slice(extra);
        args.extend_from_slice(&[URL, name]);
        self.ok(&self.dir, &args);
        self.dir.join(name)
    }

    /// `git fsck` must pass, and must find nothing missing or broken.
    fn fsck(&self, repo: &Path) {
        let out = self.run(repo, &["fsck", "--full", "--no-progress", "--no-dangling"]);
        let said = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert!(out.status.success(), "git fsck failed in {}:\n{said}", repo.display());
        assert!(said.trim().is_empty(), "git fsck complained in {}:\n{said}", repo.display());
    }

    fn rev(&self, repo: &Path, rev: &str) -> String {
        self.ok(repo, &["rev-parse", "--verify", rev])
    }

    fn count(&self, repo: &Path, rev: &str) -> usize {
        self.ok(repo, &["rev-list", "--count", rev]).parse().unwrap()
    }

    /// The shallow roots git has on record, or none.
    fn shallow(&self, repo: &Path) -> BTreeSet<String> {
        match fs::read_to_string(repo.join(".git/shallow")) {
            Ok(text) => text.lines().map(String::from).collect(),
            Err(_) => BTreeSet::new(),
        }
    }

    /// Nothing a fetch leaves behind when it is over: no `.keep` beside a
    /// pack, no lock on the shallow file.
    fn assert_no_leftovers(&self, repo: &Path) {
        let pack_dir = repo.join(".git/objects/pack");
        let keeps: Vec<_> = fs::read_dir(&pack_dir)
            .map(|d| d.filter_map(Result::ok).map(|e| e.file_name()).collect())
            .unwrap_or_default();
        let keeps: Vec<_> = keeps.iter().filter(|n| n.to_string_lossy().ends_with(".keep")).collect();
        assert!(keeps.is_empty(), "left in {}: {keeps:?}", pack_dir.display());
        assert!(!repo.join(".git/shallow.lock").exists(), "shallow.lock left in {}", repo.display());
    }
}

fn posts(log: &[Exchange], service: &str) -> Vec<Exchange> {
    log.iter().filter(|c| c.method == "POST" && c.target.ends_with(service)).cloned().collect()
}

/// The lines of an upload-pack request that begin with `word`.
fn request_lines(call: &Exchange, word: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut rest = &call.request_body[..];
    while rest.len() >= 4 {
        let len = usize::from_str_radix(std::str::from_utf8(&rest[..4]).unwrap(), 16).unwrap();
        if len == 0 {
            rest = &rest[4..];
            continue;
        }
        let line = String::from_utf8_lossy(&rest[4..len]).trim_end().to_string();
        if line.split(' ').next() == Some(word) {
            lines.push(line);
        }
        rest = &rest[len..];
    }
    lines
}

/// Bytes nothing compresses: xorshift64*, from a seed.
fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.max(1);
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        out.extend_from_slice(&state.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes());
    }
    out.truncate(len);
    out
}

// ---------------------------------------------------------------------------
// The tests
// ---------------------------------------------------------------------------

#[test]
fn clone_checks_out_the_branch_the_symref_names() {
    let Some(bed) = bed("clone_checks_out_the_branch_the_symref_names") else { return };
    let tip = bed.commit("hello.txt", b"hello\n");
    // Three branches on one commit, so that nothing but the symref can say
    // which of them HEAD is: not the commit, not a name git would guess.
    bed.ok(&bed.seed, &["branch", "main"]);
    bed.ok(&bed.seed, &["branch", "aaa-first"]);
    bed.publish(&["trunk", "main", "aaa-first"]);

    for (dir, url) in [("plain", URL), ("dot-git", "cap::github/test-org/test-repo.git")] {
        bed.gateway.take_log();
        bed.ok(&bed.dir, &["clone", "-q", url, dir]);
        let repo = bed.dir.join(dir);
        assert_eq!(bed.ok(&repo, &["symbolic-ref", "HEAD"]), "refs/heads/trunk");
        assert_eq!(bed.ok(&repo, &["symbolic-ref", "refs/remotes/origin/HEAD"]), "refs/remotes/origin/trunk");
        assert_eq!(bed.rev(&repo, "HEAD"), tip);
        assert_eq!(fs::read(repo.join("hello.txt")).unwrap(), b"hello\n");
        for branch in ["trunk", "main", "aaa-first"] {
            assert_eq!(bed.rev(&repo, &format!("refs/remotes/origin/{branch}")), tip);
        }
        bed.fsck(&repo);
        bed.assert_no_leftovers(&repo);

        // Two calls, both to `git.fetch`, the repository named without `.git`.
        let log = bed.gateway.take_log();
        let seen: Vec<(&str, &str, u16)> = log.iter().map(|c| (c.method.as_str(), c.target.as_str(), c.status)).collect();
        assert_eq!(
            seen,
            [
                ("GET", "/call/git.fetch/test-org/test-repo/info/refs?service=git-upload-pack", 200),
                ("POST", "/call/git.fetch/test-org/test-repo/git-upload-pack", 200),
            ]
        );
        assert!(request_lines(&log[1], "have").is_empty(), "a clone has nothing to offer");
        // One want an object, not one a ref; and on it what is asked of the
        // server (no progress: nobody is at a terminal here).
        assert_eq!(
            request_lines(&log[1], "want"),
            [format!("want {tip} side-band-64k ofs-delta thin-pack no-progress agent=git-remote-cap")]
        );
        assert_eq!(request_lines(&log[1], "done").len(), 1);
    }
}

#[test]
fn shallow_clone_deepens_and_unshallows_as_git_itself_does() {
    let Some(bed) = bed("shallow_clone_deepens_and_unshallows_as_git_itself_does") else { return };
    // c1 - c2 ---- m - c5      a merge, so that a depth can have two roots
    //    \- s1 --/
    let c1 = bed.commit("a.txt", b"1\n");
    bed.ok(&bed.seed, &["branch", "side"]);
    let c2 = bed.commit("a.txt", b"2\n");
    bed.ok(&bed.seed, &["checkout", "-q", "side"]);
    let s1 = bed.commit("b.txt", b"side\n");
    bed.ok(&bed.seed, &["checkout", "-q", "trunk"]);
    bed.ok(&bed.seed, &["merge", "-q", "--no-ff", "-m", "merge side", "side"]);
    let m = bed.rev(&bed.seed, "HEAD");
    let c5 = bed.commit("a.txt", b"5\n");
    bed.publish(&["trunk"]);

    // The same steps through the helper and through git's own transport, to
    // the same upstream: the shallow file must come out the same each time.
    let ours = bed.clone_into("ours", &["--depth", "1"]);
    let file_url = format!("file://{}", bed.bare.display());
    bed.ok(&bed.dir, &["clone", "-q", "--depth", "1", &file_url, "theirs"]);
    let theirs = bed.dir.join("theirs");
    let same_as_git = |step: &str| {
        assert_eq!(bed.shallow(&ours), bed.shallow(&theirs), "{step}: .git/shallow differs from git's own");
        assert_eq!(
            fs::read(ours.join(".git/shallow")).ok(),
            fs::read(theirs.join(".git/shallow")).ok(),
            "{step}: .git/shallow is not byte for byte git's own"
        );
        assert_eq!(
            bed.ok(&ours, &["rev-list", "--all"]),
            bed.ok(&theirs, &["rev-list", "--all"]),
            "{step}: the history differs from git's own"
        );
        bed.fsck(&ours);
        bed.assert_no_leftovers(&ours);
    };

    same_as_git("clone --depth 1");
    assert_eq!(bed.shallow(&ours), BTreeSet::from([c5.clone()]));
    assert_eq!(bed.count(&ours, "HEAD"), 1);
    assert_eq!(bed.ok(&ours, &["log", "--format=%H"]), c5);
    assert_eq!(bed.ok(&ours, &["rev-parse", "--is-shallow-repository"]), "true");
    let clone_call = &posts(&bed.gateway.take_log(), "git-upload-pack")[0];
    assert_eq!(request_lines(clone_call, "deepen"), ["deepen 1"]);

    // Deeper, by an absolute depth: the root moves down, to both parents.
    for repo in [&ours, &theirs] {
        bed.ok(repo, &["fetch", "-q", "--depth", "3", "origin"]);
    }
    same_as_git("fetch --depth 3");
    assert_eq!(bed.shallow(&ours), BTreeSet::from([c2.clone(), s1.clone()]));
    assert_eq!(bed.count(&ours, "HEAD"), 4);
    let deepen_call = &posts(&bed.gateway.take_log(), "git-upload-pack")[0];
    assert_eq!(request_lines(deepen_call, "shallow"), [format!("shallow {c5}")], "the roots held are told to the server");
    assert_eq!(request_lines(deepen_call, "deepen"), ["deepen 3"]);

    // The same depth again, with everything already here: the same roots
    // come back, next to nothing crosses, and nothing changes.
    for repo in [&ours, &theirs] {
        bed.ok(repo, &["fetch", "-q", "--depth", "3", "origin"]);
    }
    same_as_git("fetch --depth 3, again");
    assert_eq!(bed.shallow(&ours), BTreeSet::from([c2.clone(), s1.clone()]));
    let again_call = &posts(&bed.gateway.take_log(), "git-upload-pack")[0];
    assert!(again_call.response_bytes < 1024, "{} bytes", again_call.response_bytes);

    // An ordinary fetch into a shallow repository: new history on top, the
    // roots where they were.
    let c6 = bed.commit("a.txt", b"6\n");
    bed.publish(&["trunk"]);
    for repo in [&ours, &theirs] {
        bed.ok(repo, &["fetch", "-q", "origin"]);
    }
    same_as_git("fetch into a shallow repository");
    assert_eq!(bed.rev(&ours, "origin/trunk"), c6);
    assert_eq!(bed.shallow(&ours), BTreeSet::from([c2.clone(), s1.clone()]));
    assert_eq!(bed.count(&ours, "origin/trunk"), 5);
    let plain_call = &posts(&bed.gateway.take_log(), "git-upload-pack")[0];
    assert_eq!(request_lines(plain_call, "shallow").len(), 2, "a shallow repository always says where it ends");
    assert!(request_lines(plain_call, "deepen").is_empty());

    // Shallower again: a depth can also cut. Git adds the new root and
    // keeps the old ones on record (they are still commits without their
    // parents), and so does the helper.
    for repo in [&ours, &theirs] {
        bed.ok(repo, &["fetch", "-q", "--depth", "2", "origin"]);
    }
    same_as_git("fetch --depth 2");
    assert_eq!(bed.shallow(&ours), BTreeSet::from([c2.clone(), s1.clone(), c5.clone()]));
    assert_eq!(bed.count(&ours, "origin/trunk"), 2);

    // `--deepen` is relative, and the helper only knows an absolute depth:
    // it must fail, and change nothing, rather than cut the history to 1.
    bed.gateway.take_log();
    let stderr = bed.fails(&ours, &["fetch", "--deepen", "1", "origin"]);
    assert!(stderr.contains("--deepen is not supported"), "{stderr}");
    assert!(posts(&bed.gateway.take_log(), "git-upload-pack").is_empty(), "nothing was asked of the server");
    same_as_git("a refused fetch --deepen");

    // And all of it.
    for repo in [&ours, &theirs] {
        bed.ok(repo, &["fetch", "-q", "--unshallow", "origin"]);
    }
    same_as_git("fetch --unshallow");
    assert!(!ours.join(".git/shallow").exists(), "nothing is shallow: git keeps no file");
    assert_eq!(bed.ok(&ours, &["rev-parse", "--is-shallow-repository"]), "false");
    assert_eq!(bed.count(&ours, "origin/trunk"), 6);
    assert_eq!(bed.rev(&ours, "origin/trunk~4"), c1);
    assert_eq!(bed.rev(&ours, "origin/trunk~2"), m);
    let unshallow_call = &posts(&bed.gateway.take_log(), "git-upload-pack")[0];
    assert_eq!(request_lines(unshallow_call, "deepen"), ["deepen 2147483647"]);
}

#[test]
fn incremental_fetch_offers_what_is_here_and_receives_only_what_is_new() {
    let Some(bed) = bed("incremental_fetch_offers_what_is_here_and_receives_only_what_is_new") else { return };
    let c1 = bed.commit("big.bin", &noise(1, 1 << 20));
    bed.publish(&["trunk"]);
    let repo = bed.clone_into("work", &[]);
    let clone_call = &posts(&bed.gateway.take_log(), "git-upload-pack")[0];
    assert!(clone_call.response_bytes > 1 << 20, "the clone carried the megabyte: {}", clone_call.response_bytes);

    // Upstream moves by one small commit.
    let c2 = bed.commit("note.txt", b"a note\n");
    bed.publish(&["trunk"]);
    bed.ok(&repo, &["fetch", "-q", "origin"]);
    assert_eq!(bed.rev(&repo, "origin/trunk"), c2);
    let log = bed.gateway.take_log();
    let fetch_call = &posts(&log, "git-upload-pack")[0];
    assert!(
        request_lines(fetch_call, "have").contains(&format!("have {c1}")),
        "the fetch must say what is here: {:?}",
        request_lines(fetch_call, "have")
    );
    assert!(
        fetch_call.response_bytes < 16 << 10,
        "the megabyte was sent again: {} bytes for one small commit",
        fetch_call.response_bytes
    );
    let objects = bed.ok(&repo, &["count-objects", "-v"]);
    assert!(objects.contains("in-pack: 6"), "three objects cloned, three fetched:\n{objects}");
    bed.fsck(&repo);
    bed.assert_no_leftovers(&repo);

    // Nothing new: the refs are asked for, and no pack.
    bed.ok(&repo, &["fetch", "-q", "origin"]);
    let log = bed.gateway.take_log();
    assert_eq!(log.len(), 1, "{log:?}");
    assert!(log[0].target.ends_with("/info/refs?service=git-upload-pack"));
    assert_eq!(bed.rev(&repo, "origin/trunk"), c2);

    // Local work the server has never seen, and upstream moving again: the
    // pull merges, and still only the new commit crosses.
    fs::write(repo.join("local.txt"), b"mine\n").unwrap();
    bed.ok(&repo, &["add", "local.txt"]);
    bed.ok(&repo, &["commit", "-q", "-m", "local work"]);
    let c3 = bed.commit("note.txt", b"a longer note\n");
    bed.publish(&["trunk"]);
    bed.ok(&repo, &["pull", "-q", "--no-rebase", "--no-edit", "origin", "trunk"]);
    assert_eq!(bed.rev(&repo, "HEAD^2"), c3);
    assert_eq!(fs::read(repo.join("note.txt")).unwrap(), b"a longer note\n");
    assert_eq!(fs::read(repo.join("local.txt")).unwrap(), b"mine\n");
    let pull_call = &posts(&bed.gateway.take_log(), "git-upload-pack")[0];
    assert!(pull_call.response_bytes < 16 << 10, "{} bytes", pull_call.response_bytes);
    bed.fsck(&repo);
    bed.assert_no_leftovers(&repo);

    // Upstream rewrites its last commit: what is offered is partly no
    // longer upstream's history, and the fetch is still right and small.
    bed.ok(&bed.seed, &["commit", "-q", "--amend", "-m", "rewritten"]);
    let rewritten = bed.rev(&bed.seed, "HEAD");
    assert_ne!(rewritten, c3);
    bed.publish(&["+trunk"]);
    bed.ok(&repo, &["fetch", "-q", "origin"]);
    assert_eq!(bed.rev(&repo, "origin/trunk"), rewritten);
    assert_eq!(bed.rev(&repo, "origin/trunk~1"), c2);
    let forced_call = &posts(&bed.gateway.take_log(), "git-upload-pack")[0];
    assert!(forced_call.response_bytes < 16 << 10, "{} bytes", forced_call.response_bytes);
    bed.fsck(&repo);
    bed.assert_no_leftovers(&repo);
}

#[test]
fn tags_annotated_and_not_are_cloned_and_followed() {
    let Some(bed) = bed("tags_annotated_and_not_are_cloned_and_followed") else { return };
    let c1 = bed.commit("a.txt", b"1\n");
    bed.ok(&bed.seed, &["tag", "-a", "-m", "version one", "v1"]);
    bed.ok(&bed.seed, &["tag", "light"]);
    let c2 = bed.commit("a.txt", b"2\n");
    bed.ok(&bed.seed, &["tag", "-a", "-m", "version two", "v2"]);
    bed.publish(&["trunk", "v1", "v2", "light"]);

    // The advertisement now has peeled lines (`refs/tags/v1^{}`).
    let repo = bed.clone_into("work", &[]);
    assert_eq!(bed.ok(&repo, &["tag", "-l"]), "light\nv1\nv2");
    for (tag, kind, commit) in [("v1", "tag", &c1), ("v2", "tag", &c2), ("light", "commit", &c1)] {
        assert_eq!(bed.ok(&repo, &["cat-file", "-t", tag]), kind, "{tag}");
        assert_eq!(bed.rev(&repo, &format!("{tag}^{{commit}}")), **commit, "{tag}");
        assert_eq!(bed.rev(&repo, tag), bed.rev(&bed.seed, tag), "{tag} is the same object");
    }
    assert_eq!(bed.ok(&repo, &["tag", "-l", "--format=%(contents:subject)", "v1"]), "version one");
    bed.fsck(&repo);

    // A new commit with a new annotated tag: the fetch of the branch brings
    // the tag with it (git comes back to the helper for it).
    let c3 = bed.commit("a.txt", b"3\n");
    bed.ok(&bed.seed, &["tag", "-a", "-m", "version three", "v3"]);
    bed.publish(&["trunk", "v3"]);
    bed.gateway.take_log();
    bed.ok(&repo, &["fetch", "-q", "origin"]);
    assert_eq!(bed.rev(&repo, "origin/trunk"), c3);
    assert_eq!(bed.ok(&repo, &["cat-file", "-t", "v3"]), "tag");
    assert_eq!(bed.rev(&repo, "v3^{commit}"), c3);
    bed.fsck(&repo);
    bed.assert_no_leftovers(&repo);

    // A shallow clone takes the one commit and no tag of an older one.
    let shallow = bed.clone_into("shallow", &["--depth", "1"]);
    assert_eq!(bed.count(&shallow, "HEAD"), 1);
    bed.fsck(&shallow);
}

#[test]
fn an_empty_repository_clones_empty_and_takes_a_first_push() {
    let Some(bed) = bed("an_empty_repository_clones_empty_and_takes_a_first_push") else { return };
    let out = bed.run(&bed.dir, &["clone", URL, "work"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "cloning an empty repository is not an error:\n{stderr}");
    assert!(stderr.contains("empty repository"), "{stderr}");
    let repo = bed.dir.join("work");
    assert!(!bed.run(&repo, &["rev-parse", "--verify", "HEAD"]).status.success(), "there is no commit");
    assert_eq!(bed.ok(&repo, &["for-each-ref"]), "");
    let log = bed.gateway.take_log();
    assert_eq!(log.len(), 1, "one look at the refs, and nothing to fetch: {log:?}");

    // The first commit goes up through the push path, and comes back.
    fs::write(repo.join("first.txt"), b"first\n").unwrap();
    bed.ok(&repo, &["add", "first.txt"]);
    bed.ok(&repo, &["commit", "-q", "-m", "first"]);
    let first = bed.rev(&repo, "HEAD");
    bed.ok(&repo, &["push", "-q", "origin", "HEAD:refs/heads/trunk"]);
    assert_eq!(bed.rev(&bed.bare, "refs/heads/trunk"), first);
    bed.ok(&repo, &["fetch", "-q", "origin"]);
    assert_eq!(bed.rev(&repo, "origin/trunk"), first);
    let other = bed.clone_into("other", &[]);
    assert_eq!(bed.rev(&other, "HEAD"), first);
    assert_eq!(bed.ok(&other, &["symbolic-ref", "HEAD"]), "refs/heads/trunk");
}

#[test]
fn push_of_a_new_branch_and_a_pull_round_trip() {
    let Some(bed) = bed("push_of_a_new_branch_and_a_pull_round_trip") else { return };
    let c1 = bed.commit("a.txt", b"1\n");
    bed.publish(&["trunk"]);
    let alice = bed.clone_into("alice", &[]);
    let bob = bed.clone_into("bob", &[]);
    bed.gateway.take_log();

    // Alice pushes a new branch.
    bed.ok(&alice, &["checkout", "-q", "-b", "feature"]);
    fs::write(alice.join("feature.txt"), b"a feature\n").unwrap();
    bed.ok(&alice, &["add", "feature.txt"]);
    bed.ok(&alice, &["commit", "-q", "-m", "a feature"]);
    let feature = bed.rev(&alice, "HEAD");
    bed.ok(&alice, &["push", "-q", "-u", "origin", "feature"]);
    assert_eq!(bed.rev(&bed.bare, "refs/heads/feature"), feature);
    assert_eq!(bed.rev(&alice, "origin/feature"), feature);
    // A push asks `git.push` for the refs, and never `git.fetch`.
    let log = bed.gateway.take_log();
    let seen: Vec<(&str, &str, u16)> = log.iter().map(|c| (c.method.as_str(), c.target.as_str(), c.status)).collect();
    assert_eq!(
        seen,
        [
            ("GET", "/call/git.push/test-org/test-repo/info/refs?service=git-receive-pack", 200),
            ("POST", "/call/git.push/test-org/test-repo/git-receive-pack", 200),
        ]
    );

    // Bob sees it.
    bed.ok(&bob, &["fetch", "-q", "origin"]);
    assert_eq!(bed.rev(&bob, "origin/feature"), feature);
    assert_eq!(bed.rev(&bob, "origin/trunk"), c1);

    // Alice moves trunk; Bob pulls it; Bob moves it on; Alice pulls that.
    bed.ok(&alice, &["checkout", "-q", "trunk"]);
    fs::write(alice.join("a.txt"), b"2\n").unwrap();
    bed.ok(&alice, &["commit", "-q", "-am", "two"]);
    let c2 = bed.rev(&alice, "HEAD");
    bed.ok(&alice, &["push", "-q", "origin", "trunk"]);
    assert_eq!(bed.rev(&bed.bare, "refs/heads/trunk"), c2);

    bed.ok(&bob, &["pull", "-q", "--ff-only"]);
    assert_eq!(bed.rev(&bob, "HEAD"), c2);
    assert_eq!(fs::read(bob.join("a.txt")).unwrap(), b"2\n");
    fs::write(bob.join("a.txt"), b"3\n").unwrap();
    bed.ok(&bob, &["commit", "-q", "-am", "three"]);
    let c3 = bed.rev(&bob, "HEAD");
    bed.ok(&bob, &["push", "-q", "origin", "trunk"]);

    bed.ok(&alice, &["pull", "-q", "--ff-only"]);
    assert_eq!(bed.rev(&alice, "HEAD"), c3);
    assert_eq!(fs::read(alice.join("a.txt")).unwrap(), b"3\n");
    for repo in [&alice, &bob] {
        bed.fsck(repo);
        bed.assert_no_leftovers(repo);
    }
    bed.fsck(&bed.bare);
}

#[test]
fn a_response_cut_short_fails_the_command_and_moves_no_ref() {
    let Some(bed) = bed("a_response_cut_short_fails_the_command_and_moves_no_ref") else { return };
    let c1 = bed.commit("big.bin", &noise(2, 1 << 20));
    bed.publish(&["trunk"]);

    // A clone: cut in the middle of the pack, and cut after its last byte
    // (only the end of the chunked body is missing). Neither leaves a clone.
    // That the stand-in did cut where it was told to: its own account.
    let assert_was_cut = |fault: Fault| {
        let sent = posts(&bed.gateway.take_log(), "git-upload-pack")[0].response_bytes;
        match fault {
            Fault::CutUploadPackAfter(n) => assert_eq!(sent, n, "{fault:?}"),
            _ => assert!(sent > 1 << 20, "{fault:?}: the whole pack was sent, {sent} bytes"),
        }
    };
    for (fault, dir) in [(Fault::CutUploadPackAfter(300_000), "cut-mid"), (Fault::CutUploadPackBeforeEnd, "cut-end")] {
        bed.gateway.set_fault(fault);
        bed.gateway.take_log();
        let stderr = bed.fails(&bed.dir, &["clone", URL, dir]);
        assert_was_cut(fault);
        assert!(stderr.contains("git-remote-cap:"), "{fault:?}: the helper says why:\n{stderr}");
        assert!(stderr.contains("cut short"), "{fault:?}:\n{stderr}");
        assert!(!bed.dir.join(dir).exists(), "{fault:?}: git removes a clone that failed");
    }

    // A fetch into a good clone: the same two cuts. The command fails, the
    // remote-tracking ref stays where it was, the repository stays sound,
    // and nothing is left locked or kept.
    bed.gateway.set_fault(Fault::None);
    let repo = bed.clone_into("work", &[]);
    let c2 = bed.commit("more.bin", &noise(3, 1 << 20));
    bed.publish(&["trunk"]);
    for fault in [Fault::CutUploadPackAfter(300_000), Fault::CutUploadPackBeforeEnd] {
        bed.gateway.set_fault(fault);
        bed.gateway.take_log();
        let stderr = bed.fails(&repo, &["fetch", "origin"]);
        assert_was_cut(fault);
        assert!(stderr.contains("cut short"), "{fault:?}:\n{stderr}");
        assert_eq!(bed.rev(&repo, "origin/trunk"), c1, "{fault:?}: no ref moved");
        assert!(
            !bed.run(&repo, &["rev-parse", "--verify", "-q", "FETCH_HEAD^{commit}"]).status.success()
                || bed.rev(&repo, "FETCH_HEAD^{commit}") != c2,
            "{fault:?}: FETCH_HEAD does not name what did not arrive"
        );
        bed.fsck(&repo);
        bed.assert_no_leftovers(&repo);
    }

    // The gateway whole again: the same fetch succeeds.
    bed.gateway.set_fault(Fault::None);
    bed.ok(&repo, &["fetch", "-q", "origin"]);
    assert_eq!(bed.rev(&repo, "origin/trunk"), c2);
    bed.fsck(&repo);
    bed.assert_no_leftovers(&repo);
}

#[test]
fn a_refusal_is_shown_with_its_word_and_never_tried_on_the_other_capability() {
    let Some(bed) = bed("a_refusal_is_shown_with_its_word_and_never_tried_on_the_other_capability") else { return };
    let c1 = bed.commit("a.txt", b"1\n");
    bed.publish(&["trunk"]);

    // No grant to fetch: the clone fails, says 403, the word and the reason,
    // and does not go and ask `git.push` instead.
    bed.gateway.set_fault(Fault::RefuseFetch);
    let stderr = bed.fails(&bed.dir, &["clone", URL, "refused"]);
    assert!(stderr.contains("HTTP 403"), "{stderr}");
    assert!(stderr.contains("scope"), "{stderr}");
    assert!(stderr.contains("repository test-org/test-repo is not in this grant's scope"), "{stderr}");
    let log = bed.gateway.take_log();
    assert_eq!(log.len(), 1, "{log:?}");
    assert!(log[0].target.starts_with("/call/git.fetch/"));

    // A grant to fetch and none to push: the push fails the same way, and
    // does not go and ask `git.fetch`.
    bed.gateway.set_fault(Fault::RefusePush);
    let repo = bed.clone_into("work", &[]);
    fs::write(repo.join("a.txt"), b"2\n").unwrap();
    bed.ok(&repo, &["commit", "-q", "-am", "two"]);
    bed.gateway.take_log();
    let stderr = bed.fails(&repo, &["push", "origin", "trunk"]);
    assert!(stderr.contains("HTTP 403"), "{stderr}");
    assert!(stderr.contains("scope"), "{stderr}");
    assert!(stderr.contains("is not in this grant's scope"), "{stderr}");
    let log = bed.gateway.take_log();
    assert_eq!(log.len(), 1, "{log:?}");
    assert!(log[0].target.starts_with("/call/git.push/"));
    assert_eq!(bed.rev(&bed.bare, "refs/heads/trunk"), c1);

    // With the fetch refused too, a fetch into the clone fails and moves nothing.
    bed.gateway.set_fault(Fault::RefuseFetch);
    let stderr = bed.fails(&repo, &["fetch", "origin"]);
    assert!(stderr.contains("scope"), "{stderr}");
    assert_eq!(bed.rev(&repo, "origin/trunk"), c1);
}

#[test]
fn a_repository_over_sixteen_mebibytes_clones_as_a_stream() {
    let Some(bed) = bed("a_repository_over_sixteen_mebibytes_clones_as_a_stream") else { return };
    // Five files of 4 MiB that nothing compresses: a pack of some 20 MiB,
    // over anything the helper would once hold in memory.
    for i in 0..5u64 {
        fs::write(bed.seed.join(format!("blob-{i}.bin")), noise(100 + i, 4 << 20)).unwrap();
    }
    bed.ok(&bed.seed, &["add", "."]);
    bed.ok(&bed.seed, &["commit", "-q", "-m", "twenty mebibytes"]);
    let tip = bed.rev(&bed.seed, "HEAD");
    bed.publish(&["trunk"]);

    let repo = bed.clone_into("work", &[]);
    let call = &posts(&bed.gateway.take_log(), "git-upload-pack")[0];
    assert!(call.response_bytes > 16 << 20, "the response was only {} bytes", call.response_bytes);
    assert_eq!(bed.rev(&repo, "HEAD"), tip);
    for i in 0..5u64 {
        assert!(
            fs::read(repo.join(format!("blob-{i}.bin"))).unwrap() == noise(100 + i, 4 << 20),
            "blob-{i}.bin is not what was committed"
        );
    }
    bed.fsck(&repo);
    bed.assert_no_leftovers(&repo);
}

#[test]
fn an_unforced_push_that_is_no_fast_forward_is_refused_in_gits_words() {
    let Some(bed) = bed("an_unforced_push_that_is_no_fast_forward_is_refused_in_gits_words") else { return };
    bed.commit("a.txt", b"1\n");
    bed.publish(&["trunk"]);
    let alice = bed.clone_into("alice", &[]);
    let bob = bed.clone_into("bob", &[]);

    // Bob puts a commit on a shared branch; Alice, who never fetched it, has
    // one of her own on the same branch point.
    for who in [&alice, &bob] {
        bed.ok(who, &["checkout", "-q", "-b", "shared"]);
    }
    bed.ok(&bob, &["commit", "-q", "--allow-empty", "-m", "bob"]);
    bed.ok(&bob, &["push", "-q", "origin", "shared"]);
    let bobs = bed.rev(&bed.bare, "refs/heads/shared");
    bed.ok(&alice, &["commit", "-q", "--allow-empty", "-m", "alice"]);
    let alices = bed.rev(&alice, "HEAD");
    bed.gateway.take_log();

    // git's own trace of the conversation, to see WHICH layer refused.
    let traced_failure = |cwd: &Path, args: &[&str]| -> String {
        let out = bed.git(cwd).env("GIT_TRANSPORT_HELPER_DEBUG", "1").args(args).output().unwrap();
        assert!(!out.status.success(), "git {args:?} should have failed");
        String::from_utf8_lossy(&out.stderr).to_string()
    };

    // The old object is not in Alice's repository, so git cannot judge: it hands the push to
    // the helper (`-> push ...`), and the helper answers `error <dst> fetch first`.
    let stderr = traced_failure(&alice, &["push", "origin", "shared"]);
    assert!(stderr.contains("! [rejected]") && stderr.contains("(fetch first)"), "{stderr}");
    assert!(stderr.contains("Debug: Remote helper: -> push refs/heads/shared:refs/heads/shared"), "git did not ask the helper:\n{stderr}");
    assert!(stderr.contains("Debug: Remote helper: <- error refs/heads/shared fetch first"), "the helper did not say so:\n{stderr}");
    assert_eq!(bed.rev(&bed.bare, "refs/heads/shared"), bobs, "Bob's commit is still there");
    assert!(posts(&bed.gateway.take_log(), "git-receive-pack").is_empty(), "the refused ref never reached the gateway");

    // Fetched, git has the old object and the histories have diverged: git's own check refuses
    // before the helper is asked (no `-> push` line at all), and exits non-zero. The helper's
    // `non-fast-forward` is behind that, for a git that did not.
    bed.ok(&alice, &["fetch", "-q", "origin"]);
    bed.gateway.take_log();
    let stderr = traced_failure(&alice, &["push", "origin", "shared"]);
    assert!(stderr.contains("(non-fast-forward)"), "{stderr}");
    assert!(!stderr.contains("-> push "), "git asked the helper to push:\n{stderr}");
    assert_eq!(bed.rev(&bed.bare, "refs/heads/shared"), bobs);
    assert!(posts(&bed.gateway.take_log(), "git-receive-pack").is_empty());

    // One refused ref does not stop a good one in the same push.
    bed.ok(&alice, &["branch", "fresh", "HEAD"]);
    let stderr = bed.fails(&alice, &["push", "origin", "shared", "fresh"]);
    assert!(stderr.contains("(non-fast-forward)"), "{stderr}");
    assert_eq!(bed.rev(&bed.bare, "refs/heads/fresh"), alices);
    assert_eq!(bed.rev(&bed.bare, "refs/heads/shared"), bobs);
    bed.gateway.take_log();

    // Merged, it is a fast-forward and goes; a forced push of a rewind goes too.
    bed.ok(&alice, &["merge", "-q", "--no-edit", "origin/shared"]);
    bed.ok(&alice, &["push", "-q", "origin", "shared"]);
    assert_eq!(bed.rev(&bed.bare, "refs/heads/shared"), bed.rev(&alice, "HEAD"));
    bed.ok(&alice, &["push", "-q", "--force", "origin", "shared~2:shared"]);
    assert_eq!(bed.rev(&bed.bare, "refs/heads/shared"), bed.rev(&alice, "shared~2"));
    bed.ok(&alice, &["push", "-q", "origin", "+shared:shared"]);
    assert_eq!(bed.rev(&bed.bare, "refs/heads/shared"), bed.rev(&alice, "shared"));
}

#[test]
fn leases_and_atomic_pushes_are_refused_before_anything_is_sent() {
    let Some(bed) = bed("leases_and_atomic_pushes_are_refused_before_anything_is_sent") else { return };
    bed.commit("a.txt", b"1\n");
    bed.publish(&["trunk"]);
    let repo = bed.clone_into("work", &[]);
    fs::write(repo.join("a.txt"), b"2\n").unwrap();
    bed.ok(&repo, &["commit", "-q", "-am", "two"]);
    bed.gateway.take_log();
    // Git's exact text, per flag, as observed (git 2.4x): a lease reaches the helper and is
    // refused ref by ref; `--force-if-includes` and `--atomic` stop Git itself.
    let lease = "To cap::github/test-org/test-repo\n ! [remote rejected] HEAD -> trunk (--force-with-lease is not supported)\nerror: failed to push some refs to 'cap::github/test-org/test-repo'\n";
    for (flags, want) in [
        (&["--force-with-lease"][..], lease),
        (&["--force-with-lease=trunk"], lease),
        (&["--force-with-lease", "--force-if-includes"], "fatal: helper cap does not support --force-if-includes\n"),
        (&["--force-if-includes"], "fatal: helper cap does not support --force-if-includes\n"),
        (&["--atomic"], "fatal: helper cap does not support --atomic\n"),
    ] {
        let mut args = vec!["push"];
        args.extend_from_slice(flags);
        args.extend_from_slice(&["origin", "HEAD:refs/heads/trunk"]);
        let before = bed.rev(&bed.bare, "refs/heads/trunk");
        let stderr = bed.fails(&repo, &args);
        assert_eq!(stderr, want, "{args:?}");
        assert_eq!(bed.rev(&bed.bare, "refs/heads/trunk"), before, "{args:?} moved the ref");
    }
    assert!(posts(&bed.gateway.take_log(), "git-receive-pack").is_empty(), "no pack was ever sent");
}

#[test]
fn push_options_the_helper_does_not_honour_are_refused_not_ignored() {
    let Some(bed) = bed("push_options_the_helper_does_not_honour_are_refused_not_ignored") else { return };
    bed.commit("a.txt", b"1\n");
    bed.publish(&["trunk"]);
    let repo = bed.clone_into("work", &[]);
    fs::write(repo.join("a.txt"), b"2\n").unwrap();
    bed.ok(&repo, &["commit", "-q", "-am", "two"]);
    bed.gateway.take_log();

    for (flags, named) in [
        (&["--dry-run"][..], "dry-run"),
        (&["--atomic"][..], "atomic"),
        (&["-o", "ci.skip"][..], "push-option"),
        (&["--signed=if-asked"][..], "signed"),
    ] {
        let mut args = vec!["push"];
        args.extend_from_slice(flags);
        args.extend_from_slice(&["origin", "HEAD:refs/heads/refused"]);
        let stderr = bed.fails(&repo, &args);
        assert!(stderr.contains(named), "git {args:?} must fail over {named}:\n{stderr}");
        assert!(
            !bed.run(&bed.bare, &["rev-parse", "--verify", "-q", "refs/heads/refused"]).status.success(),
            "git {args:?} pushed"
        );
    }
    assert!(posts(&bed.gateway.take_log(), "git-receive-pack").is_empty(), "no pack was ever sent");

    // The same push without the flags goes through.
    bed.ok(&repo, &["push", "-q", "origin", "HEAD:refs/heads/refused"]);
    assert_eq!(bed.rev(&bed.bare, "refs/heads/refused"), bed.rev(&repo, "HEAD"));
}

#[test]
fn every_option_git_sends_is_answered_and_only_depth_is_accepted() {
    let Some(bed) = bed("every_option_git_sends_is_answered_and_only_depth_is_accepted") else { return };
    for i in 0..3 {
        bed.commit("a.txt", format!("{i}\n").as_bytes());
    }
    bed.ok(&bed.seed, &["tag", "-a", "-m", "one", "v1"]);
    bed.publish(&["trunk", "v1"]);

    // What git says to the helper, and what the helper answers, from git's
    // own trace of the conversation.
    let traced = |cwd: &Path, args: &[&str]| -> Vec<(String, String)> {
        let out = bed.git(cwd).env("GIT_TRANSPORT_HELPER_DEBUG", "1").args(args).output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
        assert!(out.status.success(), "git {args:?}:\n{stderr}");
        let lines: Vec<&str> = stderr.lines().collect();
        let mut options = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            if let Some(option) = line.strip_prefix("Debug: Remote helper: -> option ") {
                let reply = lines[i + 1..]
                    .iter()
                    .find_map(|l| l.strip_prefix("Debug: Remote helper: <- "))
                    .unwrap_or_else(|| panic!("no reply to option {option}"));
                options.push((option.to_string(), reply.to_string()));
            }
        }
        options
    };

    let mut seen = BTreeSet::new();
    let repo = bed.dir.join("work");
    let mut record = |what: &str, options: Vec<(String, String)>| {
        assert!(!options.is_empty(), "{what}: git sent no option at all");
        for (option, reply) in options {
            let name = option.split(' ').next().unwrap().to_string();
            if name == "depth" {
                assert_eq!(reply, "ok", "{what}: option {option}");
            } else {
                assert_eq!(reply, "unsupported", "{what}: option {option}");
            }
            seen.insert(format!("{what}: option {option} -> {reply}"));
        }
    };
    record("clone --depth 1", traced(&bed.dir, &["clone", "--depth", "1", URL, "work"]));
    bed.commit("a.txt", b"more\n");
    bed.publish(&["trunk"]);
    record("fetch", traced(&repo, &["fetch", "origin"]));
    record("fetch --unshallow", traced(&repo, &["fetch", "--unshallow", "origin"]));
    record("fetch --tags --prune -v", traced(&repo, &["fetch", "--tags", "--prune", "-v", "origin"]));
    record("pull", traced(&repo, &["pull", "--ff-only"]));
    fs::write(repo.join("a.txt"), b"mine\n").unwrap();
    bed.ok(&repo, &["commit", "-q", "-am", "mine"]);
    record("push", traced(&repo, &["push", "origin", "HEAD:refs/heads/topic"]));
    record("push --force", traced(&repo, &["push", "--force", "origin", "HEAD:refs/heads/topic"]));
    record("clone", traced(&bed.dir, &["clone", URL, "full"]));
    for line in &seen {
        println!("{line}");
    }
    bed.fsck(&repo);
}

#[test]
fn fetch_flags_the_helper_does_not_honour_fail_or_warn_and_never_pass_in_silence() {
    let Some(bed) = bed("fetch_flags_the_helper_does_not_honour_fail_or_warn_and_never_pass_in_silence") else { return };
    for i in 0..3 {
        bed.commit("a.txt", format!("{i}\n").as_bytes());
    }
    bed.ok(&bed.seed, &["tag", "v1", "HEAD~1"]);
    let tip = bed.commit("big.bin", &noise(7, 64 << 10));
    bed.publish(&["trunk", "v1"]);

    // git hands these to the helper as options, hears `unsupported`, and
    // fetches all the same: left at that, each would look honoured. The
    // helper fails the fetch instead, as git does when a server cannot.
    for (flag, named) in [("--shallow-since=2000-01-01", "--shallow-since"), ("--shallow-exclude=v1", "--shallow-exclude")] {
        bed.gateway.take_log();
        let stderr = bed.fails(&bed.dir, &["clone", flag, URL, "never"]);
        assert!(stderr.contains(&format!("{named} is not supported")), "{flag}:\n{stderr}");
        assert!(!bed.dir.join("never").exists(), "{flag}");
        assert!(posts(&bed.gateway.take_log(), "git-upload-pack").is_empty(), "{flag}: no pack was asked for");
    }
    let shallow = bed.clone_into("shallow", &["--depth", "1"]);
    let roots = bed.shallow(&shallow);
    for (flag, named) in [
        ("--shallow-since=2000-01-01", "--shallow-since"),
        ("--shallow-exclude=v1", "--shallow-exclude"),
        ("--deepen=1", "--deepen"),
    ] {
        let stderr = bed.fails(&shallow, &["fetch", flag, "origin"]);
        assert!(stderr.contains(&format!("{named} is not supported")), "{flag}:\n{stderr}");
        assert_eq!(bed.shallow(&shallow), roots, "{flag}: the shallow roots did not move");
        bed.fsck(&shallow);
        bed.assert_no_leftovers(&shallow);
    }

    // A filter is the one git itself only warns about, when a server has
    // none: everything is fetched, and it is said.
    let out = bed.run(&bed.dir, &["clone", "--filter=blob:none", URL, "partial"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(stderr.contains("--filter is not supported"), "{stderr}");
    let partial = bed.dir.join("partial");
    assert_eq!(bed.rev(&partial, "HEAD"), tip);
    let missing = bed.ok(&partial, &["rev-list", "--objects", "--missing=print", "--all"]);
    assert!(!missing.lines().any(|l| l.starts_with('?')), "every object is here:\n{missing}");
    bed.fsck(&partial);
}
