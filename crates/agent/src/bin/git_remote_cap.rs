//! `git-remote-cap`: pure-std Git remote helper for `cap::github/<owner>/<repo>` and `cap::<stem>/<owner>/<repo>`.
//!
//! Reads `HOSTSIDE_CAP_SOCK` (default `/run/hostside/cap.sock`), validates the remote URL,
//! and speaks the Git remote-helper protocol (`capabilities`, `option`, `list`,
//! `list for-push`, `fetch <oid> <name>`, `push <src>:<dst>`) over HTTP/1.1 on
//! the capability Unix socket (`R-8`, `Q-29`, `R-19`).
//!
//! Two capabilities, two routes, never one for the other:
//!
//! * fetch: `GET /call/git.fetch/<owner>/<repo>/info/refs?service=git-upload-pack`
//!   then `POST /call/git.fetch/<owner>/<repo>/git-upload-pack`;
//! * push: `GET /call/git.push/<owner>/<repo>/info/refs?service=git-receive-pack`
//!   then `POST /call/git.push/<owner>/<repo>/git-receive-pack`.
//!
//! A `<stem>` remote uses `<stem>.fetch` and `<stem>.push` in the same routes,
//! whoever supplies them (proposal 0016, `R-89`), with no fallback to the
//! `git.` names. `github` is not a stem: `cap::github/…` is the pair
//! `git.fetch` and `git.push`, as it was before stems (`K-163`).
//!
//! A push's pack is thin (deltas against objects the server has) unless the server's
//! receive-pack advertisement carries `no-thin`: gitprotocol-capabilities(5), section
//! THIN-PACK, lines 111-114 of `man gitprotocol-capabilities` as installed (git 2.43):
//! "Receive-pack ... is assumed by default to be able to handle thin packs, but can ask the
//! client not to use the feature by advertising the no-thin capability. A client MUST NOT send
//! a thin pack if the server advertises the no-thin capability." Only upload-pack has a
//! `thin-pack` capability (the client requests it); receive-pack has none to wait for.
//!
//! Smart HTTP, protocol v0, one stateless round: every request carries a
//! `Content-Length`, none carries `Git-Protocol`, `Content-Encoding` or
//! `Transfer-Encoding`. A fetch response is read as a stream (it may be
//! hundreds of MiB) and a response that ends early is an error, never a pack.
//!
//! A fetch is one `git-upload-pack` request: the wants, this repository's
//! shallow roots, `deepen <n>` if a depth was asked, then up to `MAX_HAVES`
//! `have` lines and `done`. Without `multi_ack` the server answers that with
//! one `ACK` or `NAK` and the pack, so there is no negotiation loop; a `have`
//! the server does not know costs nothing but a larger pack. The pack goes
//! to `git index-pack --stdin --fix-thin --keep`, and Git is told the `.keep`
//! file (`lock <path>`), which it removes once its refs are updated. When a
//! depth was asked, the server's `shallow` / `unshallow` lines are applied to
//! `$GIT_DIR/shallow` after the pack is stored, under Git's own lock file.
//!
//! A push is checked, before anything is sent, as Git's own send-pack would:
//! an unforced update of a ref the remote has, to an object that is not a
//! descendant of the remote's, is refused here with Git's words and never
//! reaches the gateway (`plan_push`).
//!
//! Of the options Git sets, only `depth` is honoured. (`--force` reaches the
//! helper as a `+` on each refspec, so a push is judged per refspec and never
//! needs `option force`.) Leases (`--force-with-lease`, `option cas`) and atomic
//! pushes (`option atomic true`) are not supported: Git stops before sending,
//! and a helper told either fails the push itself. sha256 repositories
//! are refused, by `list`, with a message: the helper speaks SHA-1 only.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, IsTerminal, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};

const DEFAULT_CAP_SOCK: &str = "/run/hostside/cap.sock";
const ZERO_OID_SHA1: &str = "0000000000000000000000000000000000000000";
const ZERO_OID_SHA256: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// A push request body, and any response that is held in memory.
const HTTP_BODY_MAX: usize = 16 << 20;
/// The `git-upload-pack` request (the negotiation) must stay under this.
const FETCH_REQUEST_MAX: usize = 2 << 20;
/// The whole head of a response: status line and headers.
const HTTP_HEAD_MAX: usize = 64 << 10;
/// One chunk-size line, or the trailers after the last chunk.
const HTTP_CHUNK_LINE_MAX: usize = 1024;
/// The largest pkt-line, its four length digits included.
const PKT_MAX: usize = 65520;
/// The ref advertisement is held in memory to be listed: bound it.
const ADVERT_MAX: u64 = 64 << 20;
/// `have` lines in the one negotiation round (50 bytes each).
const MAX_HAVES: usize = 4096;
/// The most `shallow` and `unshallow` lines taken from one answer: far more
/// roots than a repository's history has, and a bound on what a server can
/// make this process hold.
const SHALLOW_LINES_MAX: usize = 65536;
/// What `git fetch --unshallow` asks for.
const INFINITE_DEPTH: u32 = 0x7fff_ffff;
/// What is read of the body of a refusal or an error, to show it.
const ERROR_BODY_MAX: u64 = 8192;

fn is_valid_oid(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A SHA-1 object id as Git writes one: 40 lowercase hex digits.
fn is_sha1_oid(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_zero_oid(s: &str) -> bool {
    s == ZERO_OID_SHA1 || s == ZERO_OID_SHA256
}

fn zero_oid_for_len(len: usize) -> &'static str {
    if len == 64 {
        ZERO_OID_SHA256
    } else {
        ZERO_OID_SHA1
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("git-remote-cap: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    let raw_url = args
        .get(2)
        .or_else(|| args.get(1))
        .ok_or_else(|| "usage: git-remote-cap <remote> <url>".to_string())?;
    let remote = parse_github_url(raw_url)?;
    // compat(HS-36): `SB_CAP_SOCK` is the old name of `HOSTSIDE_CAP_SOCK`, read second and silently (a guest has nowhere to warn).
    let sock_path = env::var("HOSTSIDE_CAP_SOCK")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| env::var("SB_CAP_SOCK").ok())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_CAP_SOCK.to_string());

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = io::BufWriter::new(stdout.lock());
    handle_session(Path::new(&sock_path), &remote, &mut reader, &mut writer)
}

/// The repository a remote URL names: `<owner>` and `<repo>`, the latter
/// without its `.git`.
#[derive(Debug, PartialEq, Eq)]
struct Remote {
    stem: Option<String>,
    owner: String,
    repo: String,
}

impl Remote {
    fn base(&self, operation: &str) -> Result<String, String> {
        let capability = self.stem.as_ref().map_or_else(|| format!("git.{operation}"), |s| format!("{s}.{operation}"));
        if capability.len() > 64 {
            return Err(format!("{operation} capability name exceeds 64 bytes"));
        }
        Ok(format!("/call/{capability}/{}/{}", self.owner, self.repo))
    }
    fn fetch_base(&self) -> Result<String, String> { self.base("fetch") }
    fn push_base(&self) -> Result<String, String> { self.base("push") }
}

/// Validates `github/<owner>/<repo>` or `<stem>/<owner>/<repo>` (with optional `cap::` prefix).
/// A stem is a capability's name without its last part: `<stem>.push` is a name by the
/// gateway's rule (`^[a-z0-9][a-z0-9._-]{0,63}$`); `<stem>.fetch`, a byte longer, is judged when
/// it is used. At most
/// one trailing `.git` is stripped from `<repo>`, so `repo` and `repo.git`
/// name the same thing and the gateway is always sent the stripped form.
fn parse_github_url(raw: &str) -> Result<Remote, String> {
    const INVALID: &str = "invalid url: expected cap::github/<owner>/<repo> or cap::<stem>/<owner>/<repo>";
    let stripped = raw.strip_prefix("cap::").unwrap_or(raw);
    let mut parts = stripped.split('/');
    let host = parts.next().unwrap_or("");
    let owner = parts.next().ok_or(INVALID)?;
    let repo = parts.next().ok_or(INVALID)?;
    let stem = host != "github"
        && host.bytes().next().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && host.len() + ".push".len() <= 64
        && host.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'));
    if parts.next().is_some() || (host != "github" && !stem) {
        return Err(INVALID.into());
    }
    let repo = repo.strip_suffix(".git").unwrap_or(repo);
    validate_segment(owner, "owner").map_err(|_| INVALID)?;
    validate_segment(repo, "repo").map_err(|_| INVALID)?;
    Ok(Remote { stem: stem.then(|| host.to_string()), owner: owner.to_string(), repo: repo.to_string() })
}

/// `[A-Za-z0-9._-]{1,128}`, and neither `.` nor `..`: what the gateway takes.
/// Nothing is ever `%`-encoded, so nothing else can be sent.
fn validate_segment(seg: &str, kind: &str) -> Result<(), String> {
    if seg.is_empty() || seg.len() > 128 || seg == "." || seg == ".." {
        return Err(format!("invalid {kind} segment"));
    }
    if !seg.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')) {
        return Err(format!("invalid character in {kind} segment"));
    }
    Ok(())
}

/// What the helper remembers between the commands of one run.
#[derive(Default)]
struct Session {
    /// The refs of the last `list` / `list for-push`, for the push's old ids.
    remote_refs: BTreeMap<String, String>,
    /// `option depth <n>`: the depth of the next fetch, if one was asked.
    depth: Option<u32>,

    // The five flags below are options that change what a fetch must bring
    // and that this helper does not honour. Each is answered `unsupported`
    // (or `error`); but Git goes on to fetch all the same after either
    // answer, without a word, so the answer alone would let the flag pass
    // for honoured. They are remembered, and `fetch` then does what Git
    // itself does when a server lacks the feature: it fails for the first
    // four (`Session::fetch_blocker`) and warns for the filter.
    /// `option depth` with a value that is no depth.
    bad_depth: bool,
    /// `option deepen-relative true` (`git fetch --deepen`): the depth
    /// taken as absolute would cut the history short instead of extending it.
    deepen_relative: bool,
    /// `option deepen-since <time>` (`--shallow-since`).
    deepen_since: bool,
    /// `option deepen-not <ref>` (`--shallow-exclude`).
    deepen_not: bool,
    /// `option filter <spec>` (`--filter`, a partial clone).
    filter: bool,
    /// `option cas <ref> <expect>` (`--force-with-lease`) or `option atomic true`
    /// (`--atomic`) was received: this helper checks no lease and cannot make a push
    /// atomic, so a push after either is failed, whatever git did with `unsupported`.
    push_unsupported: Option<&'static str>,
    /// The receive-pack advertisement said `no-thin`: the push's pack must not be thin.
    push_no_thin: bool,

    /// What `git-upload-pack` advertised, from the last `list`.
    upload_caps: Option<Vec<String>>,
    /// Objects fetched earlier in this run: complete here, so `have`s.
    fetched: Vec<String>,
}

fn handle_session<R: BufRead, W: Write>(
    sock_path: &Path,
    remote: &Remote,
    stdin: &mut R,
    stdout: &mut W,
) -> Result<(), String> {
    handle_session_in(None, sock_path, remote, stdin, stdout)
}

/// `handle_session`, with git's local work done in `repo` when one is named (the helper
/// itself always runs in the repository git put it in, so it names none).
fn handle_session_in<R: BufRead, W: Write>(
    repo: Option<&Path>,
    sock_path: &Path,
    remote: &Remote,
    stdin: &mut R,
    stdout: &mut W,
) -> Result<(), String> {
    let mut session = Session::default();
    let mut line = String::new();
    loop {
        line.clear();
        let n = stdin.read_line(&mut line).map_err(|e| format!("stdin read: {e}"))?;
        if n == 0 {
            return Ok(());
        }
        let cmd = line.trim_end_matches(['\r', '\n']);
        if cmd.is_empty() {
            continue;
        }
        if cmd == "capabilities" {
            write!(stdout, "fetch\noption\npush\n\n").map_err(|e| format!("stdout write: {e}"))?;
            stdout.flush().map_err(|e| format!("stdout flush: {e}"))?;
        } else if let Some(rest) = cmd.strip_prefix("option ") {
            let reply = session.option(rest);
            writeln!(stdout, "{reply}").map_err(|e| format!("stdout write: {e}"))?;
            stdout.flush().map_err(|e| format!("stdout flush: {e}"))?;
        } else if cmd == "list" {
            // Only ever `git.fetch`: a guest may hold one grant and not the
            // other, and falling back would hide which one was refused.
            let advert = list_for_fetch(sock_path, remote)?;
            session.remote_refs.clear();
            for (oid, name) in advert.refs.iter().filter(|(_, name)| !name.ends_with("^{}")) {
                session.remote_refs.insert(name.clone(), oid.clone());
            }
            stdout
                .write_all(format_fetch_list(&advert).as_bytes())
                .map_err(|e| format!("stdout write: {e}"))?;
            stdout.flush().map_err(|e| format!("stdout flush: {e}"))?;
            session.upload_caps = Some(advert.caps);
        } else if cmd == "list for-push" {
            // Only ever `git.push`, for the same reason.
            let advert = list_for_push(sock_path, remote)?;
            session.push_no_thin = advert.no_thin;
            session.remote_refs.clear();
            for (oid, name) in &advert.refs {
                session.remote_refs.insert(name.clone(), oid.clone());
                writeln!(stdout, "{oid} {name}").map_err(|e| format!("stdout write: {e}"))?;
            }
            writeln!(stdout).map_err(|e| format!("stdout write: {e}"))?;
            stdout.flush().map_err(|e| format!("stdout flush: {e}"))?;
        } else if let Some(first) = cmd.strip_prefix("fetch ") {
            let mut wants = vec![parse_fetch_want(first)?];
            loop {
                line.clear();
                let n = stdin.read_line(&mut line).map_err(|e| format!("stdin read: {e}"))?;
                if n == 0 {
                    break;
                }
                let next = line.trim_end_matches(['\r', '\n']);
                if next.is_empty() {
                    break;
                }
                let want = next
                    .strip_prefix("fetch ")
                    .ok_or_else(|| format!("expected fetch or blank line, got: {next:?}"))?;
                wants.push(parse_fetch_want(want)?);
            }
            let lock = fetch_batch(sock_path, remote, &mut session, &wants)?;
            if let Some(keep) = lock {
                writeln!(stdout, "lock {}", keep.display()).map_err(|e| format!("stdout write: {e}"))?;
            }
            writeln!(stdout).map_err(|e| format!("stdout write: {e}"))?;
            stdout.flush().map_err(|e| format!("stdout flush: {e}"))?;
        } else if let Some(first_spec) = cmd.strip_prefix("push ") {
            let mut specs = vec![first_spec.to_string()];
            loop {
                line.clear();
                let n = stdin.read_line(&mut line).map_err(|e| format!("stdin read: {e}"))?;
                if n == 0 {
                    break;
                }
                let next = line.trim_end_matches(['\r', '\n']);
                if next.is_empty() {
                    break;
                }
                let spec = next
                    .strip_prefix("push ")
                    .ok_or_else(|| format!("expected push or blank line, got: {next:?}"))?;
                specs.push(spec.to_string());
            }
            let results = match session.push_unsupported {
                Some(why) => specs
                    .iter()
                    .map(|s| PushResult { dst: s.split_once(':').map(|(_, d)| d).unwrap_or(s).to_string(), outcome: Err(why.to_string()) })
                    .collect(),
                None => push_batch(sock_path, remote, &specs, &session.remote_refs, repo, !session.push_no_thin)?,
            };
            for PushResult { dst, outcome } in results {
                match outcome {
                    Ok(()) => writeln!(stdout, "ok {dst}"),
                    Err(why) => writeln!(stdout, "error {dst} {why}"),
                }
                .map_err(|e| format!("stdout write: {e}"))?;
            }
            writeln!(stdout).map_err(|e| format!("stdout write: {e}"))?;
            stdout.flush().map_err(|e| format!("stdout flush: {e}"))?;
        } else {
            return Err(format!("unsupported remote-helper command: {cmd:?}"));
        }
    }
}

impl Session {
    /// `option <name> <value>`: the reply line. Only `depth` is honoured, so
    /// only `depth` answers `ok`; every other option answers `unsupported`,
    /// and an option nobody handles can never look as though it took effect.
    fn option(&mut self, rest: &str) -> String {
        let (name, value) = rest.split_once(' ').unwrap_or((rest, ""));
        match name {
            "depth" => match value.parse::<u32>() {
                Ok(n) if n <= INFINITE_DEPTH && value.bytes().all(|b| b.is_ascii_digit()) => {
                    // Git takes the depth back with `option depth 0` before
                    // it returns for the tags of what it just fetched.
                    self.depth = (n > 0).then_some(n);
                    self.bad_depth = false;
                    "ok".into()
                }
                _ => {
                    self.bad_depth = true;
                    format!("error invalid depth {:?}", printable(value, 32))
                }
            },
            "deepen-relative" => {
                self.deepen_relative = value == "true";
                "unsupported".into()
            }
            "deepen-since" => {
                self.deepen_since = true;
                "unsupported".into()
            }
            "deepen-not" => {
                self.deepen_not = true;
                "unsupported".into()
            }
            "filter" => {
                self.filter = true;
                "unsupported".into()
            }
            "cas" => {
                self.push_unsupported = Some("--force-with-lease is not supported");
                "unsupported".into()
            }
            "atomic" if value == "true" => {
                self.push_unsupported = Some("--atomic is not supported");
                "unsupported".into()
            }
            _ => "unsupported".into(),
        }
    }

    /// Why the next fetch cannot be what Git was asked for, if it cannot.
    fn fetch_blocker(&self) -> Option<&'static str> {
        if self.bad_depth {
            Some("the depth asked for is not a depth")
        } else if self.deepen_relative {
            Some(
                "git fetch --deepen is not supported (the depth would be taken as absolute): \
                 use --depth=<n> or --unshallow",
            )
        } else if self.deepen_since {
            Some("--shallow-since is not supported: use --depth=<n>")
        } else if self.deepen_not {
            Some("--shallow-exclude is not supported: use --depth=<n>")
        } else {
            None
        }
    }
}

// ---------------------------------------------------------------------------
// list
// ---------------------------------------------------------------------------

/// What `git-upload-pack` advertises: the refs as Git may be told them (no
/// name that is not a ref name; a tag's peeled line, `<name>^{}`, only right
/// after the tag it peels), the capabilities of the first line, and where
/// `HEAD` points.
#[derive(Debug, Default, PartialEq, Eq)]
struct UploadAdvert {
    refs: Vec<(String, String)>,
    caps: Vec<String>,
    head_symref: Option<String>,
}

fn list_for_fetch(sock_path: &Path, remote: &Remote) -> Result<UploadAdvert, String> {
    let target = format!("{}/info/refs?service=git-upload-pack", remote.fetch_base()?);
    let resp = http_open(sock_path, "GET", &target, &[], None)?;
    if resp.status != 200 {
        return Err(http_failure("git.fetch info/refs", resp));
    }
    if !resp.body.is_delimited() {
        return Err("git.fetch info/refs: the response has neither a Content-Length nor chunked framing".into());
    }
    parse_upload_advert(resp.body.take(ADVERT_MAX + 1)).map_err(|e| format!("git.fetch info/refs: {e}"))
}

/// Parses the smart-HTTP `info/refs?service=git-upload-pack` response, to its
/// very end: the body must close cleanly after the advertisement's flush.
fn parse_upload_advert<R: Read>(body: R) -> Result<UploadAdvert, String> {
    let mut pkts = PktReader::new(body);
    match pkts.next()? {
        PktIn::Data(d) if d.strip_suffix(b"\n").unwrap_or(d) == b"# service=git-upload-pack" => {}
        _ => return Err("not a smart-HTTP git-upload-pack advertisement".into()),
    }
    if !matches!(pkts.next()?, PktIn::Flush) {
        return Err("malformed advertisement: no flush after the service line".into());
    }

    let mut advert = UploadAdvert::default();
    let mut names: HashSet<String> = HashSet::new();
    let mut first = true;
    let mut ignored = 0usize;
    loop {
        if pkts.consumed() > ADVERT_MAX {
            return Err(format!("the ref advertisement exceeds {} MiB", ADVERT_MAX >> 20));
        }
        let data = match pkts.next()? {
            PktIn::Flush => break,
            PktIn::Eof => return Err("the ref advertisement ended without its flush".into()),
            PktIn::Data(d) => d,
        };
        let (line, caps) = match data.iter().position(|&b| b == 0) {
            Some(nul) if first => (&data[..nul], Some(&data[nul + 1..])),
            Some(_) => return Err("malformed ref line: a NUL after the first line".into()),
            None => (data, None),
        };
        if let Some(caps) = caps {
            advert.caps = pkt_text(caps)?.split(' ').filter(|c| !c.is_empty()).map(String::from).collect();
            if advert.caps.iter().any(|c| c.starts_with("object-format=") && c != "object-format=sha1") {
                return Err("sha256 repositories are not supported (object-format is not sha1)".into());
            }
        }
        first = false;
        let Ok(line) = pkt_text(line) else {
            ignored += 1; // a ref name that is not UTF-8 cannot be listed
            continue;
        };
        if line.starts_with("shallow ") {
            return Err("the remote repository is itself shallow: not supported".into());
        }
        if let Some(msg) = line.strip_prefix("ERR ") {
            return Err(format!("remote error: {}", printable(msg, 512)));
        }
        let Some((oid, name)) = line.split_once(' ') else {
            return Err(format!("malformed ref line: {:?}", printable(line, 120)));
        };
        if oid.len() == 64 && is_valid_oid(oid) {
            return Err("sha256 repositories are not supported (64-digit object ids)".into());
        }
        if !is_sha1_oid(oid) {
            return Err(format!("malformed object id in ref line: {:?}", printable(oid, 80)));
        }
        if name == "capabilities^{}" && is_zero_oid(oid) {
            continue; // an empty repository: capabilities, and no ref
        }
        if let Some(tag) = name.strip_suffix("^{}") {
            // What an annotated tag points at. Git's own HTTP helper lists
            // these lines, and `git fetch` needs them: they are how it
            // knows that a tag it was not asked for points at a commit it
            // just fetched, and so is to be fetched too. Kept only where
            // Git looks for it: right after the tag itself.
            if advert.refs.last().is_some_and(|(_, last)| last == tag) {
                advert.refs.push((oid.to_string(), name.to_string()));
            }
            continue;
        }
        if !is_listable_refname(name) {
            ignored += 1;
            continue;
        }
        if names.insert(name.to_string()) {
            advert.refs.push((oid.to_string(), name.to_string()));
        }
    }
    if !matches!(pkts.next()?, PktIn::Eof) {
        return Err("unexpected data after the ref advertisement".into());
    }
    if ignored > 0 {
        eprintln!("git-remote-cap: ignoring {ignored} advertised ref(s) whose names are not ref names");
    }

    advert.head_symref = advert
        .caps
        .iter()
        .find_map(|c| c.strip_prefix("symref=HEAD:"))
        .filter(|t| t.starts_with("refs/") && is_listable_refname(t))
        .map(String::from);
    Ok(advert)
}

/// A name that may be written on a line of `list` output: `HEAD` or under
/// `refs/`, and a well-formed ref name (so no blank, no control byte, nothing
/// that could begin a second line or a second field).
fn is_listable_refname(name: &str) -> bool {
    if name == "HEAD" {
        return true;
    }
    if !name.starts_with("refs/") || name.len() > 1024 || name.ends_with('/') || name.ends_with('.') {
        return false;
    }
    if name.contains("..") || name.contains("@{") || name.contains("//") {
        return false;
    }
    if name.bytes().any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')) {
        return false;
    }
    name.split('/').all(|part| !part.starts_with('.') && !part.ends_with(".lock"))
}

/// The `list` reply: one `<oid> <name>` a ref (and one `<oid> <name>^{}`
/// after an annotated tag), `@<target> HEAD` for `HEAD` when the server said
/// where it points (so `git clone` checks that branch out), and the blank
/// line that ends it.
fn format_fetch_list(advert: &UploadAdvert) -> String {
    let symref = advert
        .head_symref
        .as_deref()
        .filter(|target| advert.refs.iter().any(|(_, name)| name == target));
    let mut out = String::new();
    for (oid, name) in &advert.refs {
        match symref {
            Some(target) if name == "HEAD" => out.push_str(&format!("@{target} HEAD\n")),
            _ => out.push_str(&format!("{oid} {name}\n")),
        }
    }
    out.push('\n');
    out
}

/// What `info/refs?service=git-receive-pack` said: the refs, and whether the server
/// advertised `no-thin` (a client must then not send a thin pack, gitprotocol-capabilities).
struct PushAdvert {
    refs: Vec<(String, String)>,
    no_thin: bool,
}

/// The capabilities of a receive-pack advertisement: those after the NUL of its first ref line.
fn receive_pack_caps(body: &[u8]) -> Vec<String> {
    let Ok(pkts) = parse_pkt_lines(body) else { return Vec::new() };
    for pkt in &pkts {
        let Pkt::Data(data) = pkt else { continue };
        if data.starts_with(b"# service=") {
            continue;
        }
        let Some(at) = data.iter().position(|&b| b == 0) else { return Vec::new() };
        return String::from_utf8_lossy(&data[at + 1..])
            .trim_end_matches(['\r', '\n'])
            .split(' ')
            .filter(|c| !c.is_empty())
            .map(String::from)
            .collect();
    }
    Vec::new()
}

fn list_for_push(sock_path: &Path, remote: &Remote) -> Result<PushAdvert, String> {
    let target = format!("{}/info/refs?service=git-receive-pack", remote.push_base()?);
    let mut resp = http_open(sock_path, "GET", &target, &[], None)?;
    if resp.status != 200 {
        return Err(http_failure("git.push info/refs", resp));
    }
    let body = read_capped(&mut resp.body, HTTP_BODY_MAX)?;
    let refs = parse_info_refs_pkt(&body)?;
    let no_thin = receive_pack_caps(&body).iter().any(|c| c == "no-thin");
    Ok(PushAdvert { refs, no_thin })
}

// ---------------------------------------------------------------------------
// fetch
// ---------------------------------------------------------------------------

/// `fetch <oid> <name>`: the object id. The name is Git's own business.
fn parse_fetch_want(rest: &str) -> Result<String, String> {
    let oid = rest.split(' ').next().unwrap_or("");
    if !is_sha1_oid(oid) {
        return Err(format!("malformed fetch command: {:?}", printable(rest, 120)));
    }
    Ok(oid.to_string())
}

/// One batch of `fetch` lines: one `git-upload-pack` request, its response
/// streamed into `git index-pack`. Returns the pack's `.keep` file, which Git
/// removes once it has updated its refs.
fn fetch_batch(
    sock_path: &Path,
    remote: &Remote,
    session: &mut Session,
    wants: &[String],
) -> Result<Option<PathBuf>, String> {
    if let Some(why) = session.fetch_blocker() {
        return Err(why.into());
    }
    if session.filter {
        eprintln!("git-remote-cap: warning: --filter is not supported: every object is fetched");
        session.filter = false; // said once
    }
    if session.upload_caps.is_none() {
        session.upload_caps = Some(list_for_fetch(sock_path, remote)?.caps);
    }
    let caps = session.upload_caps.as_deref().unwrap_or(&[]);
    let has = |cap: &str| caps.iter().any(|c| c == cap);
    if !has("side-band-64k") {
        return Err("the server does not support side-band-64k".into());
    }

    let shallow_path = git_path("shallow")?;
    let local_shallow = read_shallow_file(&shallow_path)?;
    if (session.depth.is_some() || !local_shallow.is_empty()) && !has("shallow") {
        return Err("the server does not support shallow clients".into());
    }

    let mut want_caps = vec!["side-band-64k"];
    for optional in ["ofs-delta", "thin-pack"] {
        if has(optional) {
            want_caps.push(optional);
        }
    }
    // Progress is for a person at a terminal; a log gets the errors only.
    if has("no-progress") && !io::stderr().is_terminal() {
        want_caps.push("no-progress");
    }
    if caps.iter().any(|c| c.starts_with("agent=")) {
        want_caps.push("agent=git-remote-cap");
    }

    let haves = local_haves(&session.fetched, MAX_HAVES)?;
    let body = build_upload_request(wants, &want_caps, &local_shallow, session.depth, &haves, FETCH_REQUEST_MAX)?;

    let target = format!("{}/git-upload-pack", remote.fetch_base()?);
    let headers = [
        ("Content-Type", "application/x-git-upload-pack-request"),
        ("Accept", "application/x-git-upload-pack-result"),
    ];
    let resp = http_open(sock_path, "POST", &target, &headers, Some(&body))?;
    if resp.status != 200 {
        return Err(http_failure("git.fetch git-upload-pack", resp));
    }
    if !resp.body.is_delimited() {
        return Err("git.fetch git-upload-pack: the response has neither a Content-Length nor chunked framing".into());
    }

    let mut sink = PackSink::new();
    let result = read_upload_pack_result(
        resp.body,
        session.depth.is_some(),
        &mut |data| sink.write(data),
        &mut io::stderr(),
    );
    let update = match result {
        Ok(update) => update,
        Err(e) => {
            sink.abort();
            return Err(format!("git.fetch git-upload-pack: {e}"));
        }
    };
    let keep = match sink.finish()? {
        Some(hex) => Some(git_path(&format!("objects/pack/pack-{hex}.keep"))?),
        None => None,
    };
    if session.depth.is_some() {
        if let Err(e) = write_shallow_file(&shallow_path, &local_shallow, &update) {
            if let Some(keep) = &keep {
                let _ = fs::remove_file(keep);
            }
            return Err(e);
        }
    }
    session.fetched.extend(wants.iter().cloned());
    Ok(keep)
}

/// The `git-upload-pack` request of a single stateless round: the wants (the
/// first with the capabilities), this repository's shallow roots, the depth,
/// a flush, what is already here, and `done`. The server then answers with
/// one `ACK` or `NAK` and the pack; no second round is ever needed.
///
/// The `have`s are advice: every one the server knows makes the pack
/// smaller, none is needed for the pack to be right. They are cut to what
/// fits under `max`; wants that do not fit are an error.
fn build_upload_request(
    wants: &[String],
    caps: &[&str],
    shallow: &BTreeSet<String>,
    depth: Option<u32>,
    haves: &[String],
    max: usize,
) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    let mut seen = HashSet::new();
    for want in wants {
        if !seen.insert(want.as_str()) {
            continue;
        }
        let line = if seen.len() == 1 {
            format!("want {want} {}\n", caps.join(" "))
        } else {
            format!("want {want}\n")
        };
        write_pkt_line(&mut body, line.as_bytes());
    }
    if seen.is_empty() {
        return Err("fetch: nothing to want".into());
    }
    for oid in shallow {
        write_pkt_line(&mut body, format!("shallow {oid}\n").as_bytes());
    }
    if let Some(n) = depth {
        write_pkt_line(&mut body, format!("deepen {n}\n").as_bytes());
    }
    body.extend_from_slice(b"0000");
    let done = b"0009done\n";
    if body.len() + done.len() >= max {
        return Err(format!(
            "fetch: {} wants make a request of over {} MiB; fetch fewer refs at once",
            seen.len(),
            max >> 20
        ));
    }
    for have in haves {
        if seen.contains(have.as_str()) {
            continue;
        }
        let line = format!("have {have}\n");
        if body.len() + 4 + line.len() + done.len() >= max {
            break;
        }
        write_pkt_line(&mut body, line.as_bytes());
    }
    body.extend_from_slice(done);
    Ok(body)
}

/// What this repository already holds, as up to `limit` object ids: the tips
/// of its refs (the remote-tracking ones first, then the branches, then the
/// rest, each with what a tag peels to), what this run already fetched, and
/// then the newest commits behind them.
fn local_haves(fetched: &[String], limit: usize) -> Result<Vec<String>, String> {
    let refs = git_output(&["for-each-ref", "--format=%(objectname) %(*objectname) %(refname)"])?;
    let mut tips: Vec<(u8, &str, &str)> = Vec::new();
    for line in refs.lines() {
        let mut fields = line.splitn(3, ' ');
        let (oid, peeled, name) = (fields.next().unwrap_or(""), fields.next().unwrap_or(""), fields.next().unwrap_or(""));
        let rank = if name.starts_with("refs/remotes/") {
            0
        } else if name.starts_with("refs/heads/") {
            1
        } else {
            2
        };
        tips.push((rank, oid, peeled));
    }
    tips.sort_by_key(|t| t.0);

    let mut seen = HashSet::new();
    let mut haves = Vec::new();
    let candidates = tips.iter().flat_map(|t| [t.1, t.2]).chain(fetched.iter().map(String::as_str));
    for oid in candidates {
        if haves.len() >= limit {
            return Ok(haves);
        }
        if is_sha1_oid(oid) && seen.insert(oid.to_string()) {
            haves.push(oid.to_string());
        }
    }
    if haves.is_empty() {
        return Ok(haves); // nothing here yet: a clone
    }
    let count = format!("--max-count={limit}");
    if let Ok(history) = git_output(&["rev-list", &count, "--all"]) {
        for oid in history.lines() {
            if haves.len() >= limit {
                break;
            }
            if is_sha1_oid(oid) && seen.insert(oid.to_string()) {
                haves.push(oid.to_string());
            }
        }
    }
    Ok(haves)
}

/// The shallow roots the server named in answer to a `deepen`.
#[derive(Debug, Default, PartialEq, Eq)]
struct ShallowUpdate {
    shallow: Vec<String>,
    unshallow: Vec<String>,
}

/// Reads a `git-upload-pack` response to its very end: the shallow list (if
/// a depth was asked), `ACK` / `NAK`, then the side-band stream until its
/// flush, and then the clean end of the body. Band 1 goes to `pack`, band 2
/// to `progress`, band 3 is the server's error. A response that stops
/// anywhere before that end is an error.
fn read_upload_pack_result<R: Read>(
    body: R,
    deepen: bool,
    pack: &mut dyn FnMut(&[u8]) -> Result<(), String>,
    progress: &mut dyn Write,
) -> Result<ShallowUpdate, String> {
    let mut pkts = PktReader::new(body);
    let mut update = ShallowUpdate::default();
    if deepen {
        loop {
            let line = match pkts.next()? {
                PktIn::Flush => break,
                PktIn::Eof => return Err("the response ended inside the shallow list".into()),
                PktIn::Data(d) => pkt_text(d)?,
            };
            if update.shallow.len() + update.unshallow.len() >= SHALLOW_LINES_MAX {
                return Err("the server's shallow list is longer than this helper takes".into());
            }
            if let Some(oid) = line.strip_prefix("shallow ").filter(|o| is_sha1_oid(o)) {
                update.shallow.push(oid.to_string());
            } else if let Some(oid) = line.strip_prefix("unshallow ").filter(|o| is_sha1_oid(o)) {
                update.unshallow.push(oid.to_string());
            } else if let Some(msg) = line.strip_prefix("ERR ") {
                return Err(format!("remote error: {}", printable(msg, 512)));
            } else {
                return Err(format!("expected shallow or unshallow, got {:?}", printable(line, 120)));
            }
        }
    }

    let mut remote_says = ProgressLines::default();
    let mut in_side_band = false;
    loop {
        let data = match pkts.next()? {
            PktIn::Flush if in_side_band => break,
            PktIn::Flush => return Err("the server sent no pack".into()),
            PktIn::Eof => return Err("the response ended before the end of the pack".into()),
            PktIn::Data(d) => d,
        };
        match data.first() {
            Some(1) => {
                in_side_band = true;
                pack(&data[1..])?;
            }
            Some(2) => {
                in_side_band = true;
                remote_says.feed(&data[1..], progress);
            }
            Some(3) => {
                remote_says.finish(progress);
                return Err(format!("remote error: {}", printable(&String::from_utf8_lossy(&data[1..]), 512)));
            }
            _ if in_side_band => return Err("malformed side-band packet".into()),
            _ => {
                let line = pkt_text(data)?;
                if let Some(msg) = line.strip_prefix("ERR ") {
                    return Err(format!("remote error: {}", printable(msg, 512)));
                }
                if line != "NAK" && !line.starts_with("ACK ") {
                    return Err(format!("expected ACK or NAK, got {:?}", printable(line, 120)));
                }
            }
        }
    }
    remote_says.finish(progress);
    if !matches!(pkts.next()?, PktIn::Eof) {
        return Err("unexpected data after the end of the pack".into());
    }
    Ok(update)
}

/// Band 2, a line at a time, each as `remote: <text>` and with every control
/// byte taken out: what a server says is shown, never interpreted.
#[derive(Default)]
struct ProgressLines {
    line: Vec<u8>,
}

impl ProgressLines {
    fn feed(&mut self, data: &[u8], out: &mut dyn Write) {
        for &b in data {
            if b == b'\n' || b == b'\r' {
                self.emit(b, out);
            } else {
                self.line.push(b);
                if self.line.len() >= 4096 {
                    self.emit(b'\n', out);
                }
            }
        }
    }

    fn finish(&mut self, out: &mut dyn Write) {
        self.emit(b'\n', out);
    }

    fn emit(&mut self, end: u8, out: &mut dyn Write) {
        if self.line.is_empty() {
            return;
        }
        let text = printable(&String::from_utf8_lossy(&self.line), 4096);
        let _ = out.write_all(format!("remote: {text}{}", end as char).as_bytes());
        let _ = out.flush();
        self.line.clear();
    }
}

/// The number of objects a pack's 12-byte header declares.
fn pack_object_count(header: &[u8]) -> Result<u32, String> {
    if header.len() != 12 || &header[..4] != b"PACK" {
        return Err("the server's pack does not begin with PACK".into());
    }
    let version = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
    if version != 2 && version != 3 {
        return Err(format!("unsupported pack version {version}"));
    }
    Ok(u32::from_be_bytes([header[8], header[9], header[10], header[11]]))
}

/// Where band 1 goes: `git index-pack --stdin --fix-thin --keep`, started
/// once the pack's header has shown it holds an object. A pack of no objects
/// (everything asked for is already here) starts nothing.
struct PackSink {
    header: Vec<u8>,
    objects: Option<u32>,
    total: u64,
    child: Option<Child>,
    stdin: Option<ChildStdin>,
}

impl PackSink {
    fn new() -> Self {
        PackSink { header: Vec::with_capacity(12), objects: None, total: 0, child: None, stdin: None }
    }

    fn write(&mut self, mut data: &[u8]) -> Result<(), String> {
        self.total += data.len() as u64;
        if self.objects.is_none() {
            let take = (12 - self.header.len()).min(data.len());
            self.header.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.header.len() < 12 {
                return Ok(());
            }
            let count = pack_object_count(&self.header)?;
            self.objects = Some(count);
            if count > 0 {
                let keep = format!("--keep=git-remote-cap {}", std::process::id());
                let mut child = Command::new("git")
                    .args(["index-pack", "--stdin", "--fix-thin", &keep])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .spawn()
                    .map_err(|e| format!("git index-pack: {e}"))?;
                self.stdin = child.stdin.take();
                self.child = Some(child);
                self.feed(&self.header.clone())?;
            }
        }
        self.feed(data)
    }

    fn feed(&mut self, data: &[u8]) -> Result<(), String> {
        match self.stdin.as_mut() {
            Some(stdin) => stdin.write_all(data).map_err(|e| format!("git index-pack stopped reading the pack: {e}")),
            None => Ok(()), // a pack of no objects: only its checksum follows
        }
    }

    /// Closes the pack and waits for `git index-pack`: `Ok(None)` when the
    /// pack held nothing (or its `.keep` already existed), else the pack's
    /// name, whose `.keep` file now exists.
    fn finish(mut self) -> Result<Option<String>, String> {
        match self.objects {
            None => return Err("the server sent no pack".into()),
            Some(0) if self.total == 12 + 20 => return Ok(None),
            Some(0) => return Err("malformed pack: no objects, yet more than a checksum".into()),
            Some(_) => {}
        }
        let (ok, said) = self.wait();
        if !ok {
            return Err("git index-pack failed: the pack was not stored".into());
        }
        match parse_index_pack_output(&said) {
            Some((kept, hex)) => Ok(kept.then_some(hex)),
            None => Err(format!("unexpected output from git index-pack: {:?}", printable(&said, 120))),
        }
    }

    /// The response failed: let `git index-pack` see the end of its input,
    /// and should it have stored a whole pack all the same (the cut came
    /// after the pack's last byte), take the `.keep` away so that the pack
    /// is ordinary garbage and not kept for ever.
    fn abort(mut self) {
        if self.child.is_none() {
            return;
        }
        let (ok, said) = self.wait();
        if !ok {
            return;
        }
        if let Some((true, hex)) = parse_index_pack_output(&said) {
            if let Ok(keep) = git_path(&format!("objects/pack/pack-{hex}.keep")) {
                let _ = fs::remove_file(keep);
            }
        }
    }

    fn wait(&mut self) -> (bool, String) {
        drop(self.stdin.take());
        let Some(mut child) = self.child.take() else {
            return (false, String::new());
        };
        let mut said = String::new();
        if let Some(out) = child.stdout.take() {
            let _ = out.take(1024).read_to_string(&mut said);
        }
        (child.wait().is_ok_and(|s| s.success()), said)
    }
}

/// `keep\t<hex>` (the `.keep` file was made) or `pack\t<hex>` (it was there).
fn parse_index_pack_output(said: &str) -> Option<(bool, String)> {
    let (kind, hex) = said.trim_end().split_once('\t')?;
    let kept = match kind {
        "keep" => true,
        "pack" => false,
        _ => return None,
    };
    is_valid_oid(hex).then(|| (kept, hex.to_string()))
}

/// The shallow roots recorded in `$GIT_DIR/shallow`; none if it is not there.
fn read_shallow_file(path: &Path) -> Result<BTreeSet<String>, String> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(e) => return Err(format!("read {}: {e}", path.display())),
    };
    let mut roots = BTreeSet::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if !is_sha1_oid(line) {
            return Err(format!("{}: not an object id: {:?}", path.display(), printable(line, 80)));
        }
        roots.insert(line.to_string());
    }
    Ok(roots)
}

/// The shallow roots after the server's answer: what was shallow, plus every
/// `shallow`, minus every `unshallow`. An `unshallow` of a commit that was
/// never shallow here is the server's mistake, and refused.
fn apply_shallow_update(old: &BTreeSet<String>, update: &ShallowUpdate) -> Result<BTreeSet<String>, String> {
    let mut roots = old.clone();
    roots.extend(update.shallow.iter().cloned());
    for oid in &update.unshallow {
        if !old.contains(oid) {
            return Err(format!("the server unshallowed {oid}, which is not shallow here"));
        }
        roots.remove(oid);
    }
    Ok(roots)
}

/// Records the new shallow roots as Git does: sorted, one a line, written to
/// `shallow.lock` (Git's own lock on the file) and renamed into place; and no
/// file at all once nothing is shallow any more. Called only after the pack
/// is stored, so the file never names a commit that is not here.
fn write_shallow_file(path: &Path, old: &BTreeSet<String>, update: &ShallowUpdate) -> Result<(), String> {
    let roots = apply_shallow_update(old, update)?;
    if roots == *old {
        return Ok(());
    }
    let mut lock = path.as_os_str().to_owned();
    lock.push(".lock");
    let lock = PathBuf::from(lock);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&lock)
        .map_err(|e| format!("cannot lock {}: {e} (is another git process running?)", path.display()))?;
    let text: String = roots.iter().map(|oid| format!("{oid}\n")).collect();
    let written = file.write_all(text.as_bytes()).and_then(|()| file.sync_all()).and_then(|()| {
        if roots.is_empty() {
            match fs::remove_file(path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
                _ => fs::remove_file(&lock),
            }
        } else {
            fs::rename(&lock, path)
        }
    });
    written.map_err(|e| {
        let _ = fs::remove_file(&lock);
        format!("update {}: {e}", path.display())
    })
}

/// `git <args>`, its standard output.
fn git_output(args: &[&str]) -> Result<String, String> {
    let out = Command::new("git")
        .args(args)
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| format!("git {}: {e}", args[0]))?;
    if !out.status.success() {
        return Err(format!("git {} failed ({})", args[0], out.status));
    }
    String::from_utf8(out.stdout).map_err(|_| format!("git {}: output is not UTF-8", args[0]))
}

/// A path inside this repository, by Git's own account of where it is
/// (`$GIT_DIR`, the common directory of a worktree, `$GIT_OBJECT_DIRECTORY`),
/// made absolute.
fn git_path(name: &str) -> Result<PathBuf, String> {
    let out = git_output(&["rev-parse", "--git-path", name])?;
    let path = PathBuf::from(out.trim_end_matches('\n'));
    if path.as_os_str().is_empty() {
        return Err(format!("git rev-parse --git-path {name}: no path"));
    }
    if path.is_absolute() {
        return Ok(path);
    }
    Ok(env::current_dir().map_err(|e| format!("current directory: {e}"))?.join(path))
}

// ---------------------------------------------------------------------------
// push
// ---------------------------------------------------------------------------

struct PushResult {
    dst: String,
    outcome: Result<(), String>,
}

struct Update {
    old_oid: String,
    new_oid: String,
    dst: String,
}

/// Why Git itself would refuse an unforced update of `dst` from `old` to
/// `new`, in the words Git's transport-helper reads off an `error` line:
/// `already exists` (a tag), `fetch first` (the old object is not here),
/// `needs force` (an object that is no commit), `non-fast-forward`. `None`
/// when the update is a fast-forward. This is the check send-pack makes for
/// the transports Git speaks itself, and a helper that implements `push`
/// owes it. It is the client's courtesy, not a wall: the gateway judges where
/// a ref may move, and a forced push, or a client that is not this helper,
/// moves it wherever the policy allows.
fn unforced_refusal(repo: Option<&Path>, dst: &str, old: &str, new: &str) -> Option<&'static str> {
    if dst.starts_with("refs/tags/") {
        return Some("already exists");
    }
    if !git_has_object_in(repo, old) {
        return Some("fetch first");
    }
    // Both ends must be commits (or tags of commits) before history means anything: Git's
    // own word for the rest is `needs force`. The type is decided outright, and only a clean
    // "not a commit" says so; a failure of the check itself is no reason to tell anyone to force.
    // `old` and `new` are lowercase hex object ids of 40 digits (checked where they come from), so no
    // `--end-of-options` is needed, and the minimum git is the helper's own.
    for oid in [old, new] {
        let type_of = |spec: &str| {
            git_command(repo)
                .args(["cat-file", "-t", spec])
                .stderr(Stdio::null())
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        };
        match type_of(oid).as_deref() {
            Some("commit") => {}
            Some("tree" | "blob") => return Some("needs force"),
            // A tag: what it finally points at decides. A target that cannot be read is
            // no "not a commit".
            Some("tag") => match type_of(&format!("{oid}^{{}}")).as_deref() {
                Some("commit") => {}
                Some(_) => return Some("needs force"),
                None => return Some(CANNOT_CHECK),
            },
            _ => return Some(CANNOT_CHECK),
        }
    }
    let status = git_command(repo)
        .args(["merge-base", "--is-ancestor", "--end-of-options", old, new])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    match status.map(|s| s.code()) {
        Ok(Some(0)) => None,
        Ok(Some(1)) => Some("non-fast-forward"),
        _ => Some(CANNOT_CHECK),
    }
}

/// What the helper says when it could not decide, and so did not send the ref. Not one
/// of the words Git maps, so Git shows it as `[remote rejected]`, with no advice to force.
const CANNOT_CHECK: &str = "cannot check history";

/// The updates to send, and the refs refused before anything is sent (by
/// destination, with the reason Git is told).
fn plan_push(
    specs: &[String],
    remote_refs: &BTreeMap<String, String>,
    repo: Option<&Path>,
) -> Result<(Vec<Update>, BTreeMap<String, String>), String> {
    let mut updates = Vec::with_capacity(specs.len());
    let mut prep_errors: BTreeMap<String, String> = BTreeMap::new();
    let default_zero = remote_refs
        .values()
        .next()
        .map(|o| zero_oid_for_len(o.len()))
        .unwrap_or(ZERO_OID_SHA1);
    for spec in specs {
        let Some((src_raw, dst_raw)) = spec.split_once(':') else {
            return Err(format!("invalid push refspec: {spec:?}"));
        };
        let forced = src_raw.starts_with('+');
        let src = src_raw.strip_prefix('+').unwrap_or(src_raw);
        let dst = dst_raw.to_string();
        let new_oid = if src.is_empty() {
            let len = remote_refs.get(&dst).map(|o| o.len()).unwrap_or(default_zero.len());
            zero_oid_for_len(len).to_string()
        } else {
            match git_rev_parse_in(repo, src) {
                Ok(oid) => oid,
                Err(e) => {
                    prep_errors.insert(dst.clone(), e);
                    continue;
                }
            }
        };
        let old_oid = remote_refs
            .get(&dst)
            .cloned()
            .unwrap_or_else(|| zero_oid_for_len(new_oid.len()).to_string());
        // A delete, a new ref and a ref left where it is need no history;
        // an update of an existing ref to another object is what Git
        // refuses unless it is forced.
        if !forced && !is_zero_oid(&new_oid) && !is_zero_oid(&old_oid) && old_oid != new_oid {
            if let Some(why) = unforced_refusal(repo, &dst, &old_oid, &new_oid) {
                prep_errors.insert(dst, why.to_string());
                continue;
            }
        }
        updates.push(Update { old_oid, new_oid, dst });
    }
    Ok((updates, prep_errors))
}

fn push_batch(
    sock_path: &Path,
    remote: &Remote,
    specs: &[String],
    remote_refs: &BTreeMap<String, String>,
    repo: Option<&Path>,
    thin: bool,
) -> Result<Vec<PushResult>, String> {
    let (updates, prep_errors) = plan_push(specs, remote_refs, repo)?;

    if updates.is_empty() {
        return Ok(specs
            .iter()
            .map(|s| {
                let dst = s.split_once(':').map(|(_, d)| d).unwrap_or(s).to_string();
                let msg = prep_errors.get(&dst).cloned().unwrap_or_else(|| "no valid refspec".into());
                PushResult { dst, outcome: Err(msg) }
            })
            .collect());
    }

    let mut req_body = Vec::new();
    for (i, u) in updates.iter().enumerate() {
        let line = if i == 0 {
            format!("{} {} {}\0report-status\n", u.old_oid, u.new_oid, u.dst)
        } else {
            format!("{} {} {}\n", u.old_oid, u.new_oid, u.dst)
        };
        write_pkt_line(&mut req_body, line.as_bytes());
    }
    req_body.extend_from_slice(b"0000");

    let new_oids: Vec<String> = updates
        .iter()
        .filter(|u| !is_zero_oid(&u.new_oid))
        .map(|u| u.new_oid.clone())
        .collect();
    if !new_oids.is_empty() {
        let pack = build_pack(repo, thin, &new_oids, remote_refs.values())?;
        req_body.extend_from_slice(&pack);
    }

    if req_body.len() > HTTP_BODY_MAX {
        return Err(format!(
            "push payload ({} bytes) exceeds 16 MiB cap",
            req_body.len()
        ));
    }

    let target = format!("{}/git-receive-pack", remote.push_base()?);
    let headers = [
        ("Content-Type", "application/x-git-receive-pack-request"),
        ("Accept", "application/x-git-receive-pack-result"),
    ];
    let mut resp = http_open(sock_path, "POST", &target, &headers, Some(&req_body))?;
    if resp.status != 200 {
        let msg = refused_status(resp.status, resp.refusal.as_deref());
        // The ref statuses carry the status alone; why is for a person.
        eprintln!("git-remote-cap: {}", http_failure("git.push git-receive-pack", resp));
        // A ref the helper refused itself keeps its own reason; only the refs that were
        // sent were refused by the gateway.
        return Ok(specs
            .iter()
            .map(|s| {
                let dst = s.split_once(':').map(|(_, d)| d).unwrap_or(s).to_string();
                let why = prep_errors.get(&dst).cloned().unwrap_or_else(|| msg.clone());
                PushResult { dst, outcome: Err(why) }
            })
            .collect());
    }
    let resp_body = read_capped(&mut resp.body, HTTP_BODY_MAX)?;

    let report = parse_receive_pack_report(&resp_body)?;
    let mut out = Vec::with_capacity(specs.len());
    for spec in specs {
        let dst = spec.split_once(':').map(|(_, d)| d).unwrap_or(spec).to_string();
        if let Some(err) = prep_errors.get(&dst) {
            out.push(PushResult { dst, outcome: Err(err.clone()) });
        } else if let Some(ref unpack_err) = report.unpack_err {
            out.push(PushResult { dst, outcome: Err(unpack_err.clone()) });
        } else if let Some(res) = report.refs.get(&dst) {
            out.push(PushResult { dst, outcome: res.clone() });
        } else {
            out.push(PushResult { dst, outcome: Err("missing ref status from server".into()) });
        }
    }
    Ok(out)
}

/// `git`, run in `repo` when one is named, else where this process is.
fn git_command(repo: Option<&Path>) -> Command {
    let mut cmd = Command::new("git");
    if let Some(repo) = repo {
        cmd.arg("-C").arg(repo);
    }
    cmd
}

fn git_rev_parse_in(repo: Option<&Path>, rev: &str) -> Result<String, String> {
    let out = git_command(repo)
        .args(["rev-parse", "--verify", "--end-of-options", rev])
        .output()
        .map_err(|e| format!("git rev-parse: {e}"))?;
    if !out.status.success() {
        return Err(format!("cannot resolve {rev:?}"));
    }
    let oid = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !is_valid_oid(&oid) {
        return Err(format!("unexpected oid from git rev-parse: {oid:?}"));
    }
    Ok(oid)
}

fn git_has_object_in(repo: Option<&Path>, oid: &str) -> bool {
    if !is_valid_oid(oid) || is_zero_oid(oid) {
        return false;
    }
    git_command(repo)
        .args(["cat-file", "-e", "--end-of-options", oid])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn build_pack<'a>(repo: Option<&Path>, thin: bool, new_oids: &[String], have_oids: impl Iterator<Item = &'a String>) -> Result<Vec<u8>, String> {
    let mut args = vec!["pack-objects", "--stdout", "--revs", "-q"];
    if thin {
        args.push("--thin");
    }
    let mut child = git_command(repo)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("git pack-objects: {e}"))?;

    {
        let mut stdin = child.stdin.take().ok_or("missing stdin")?;
        for oid in new_oids {
            writeln!(stdin, "{oid}").map_err(|e| format!("pack-objects stdin: {e}"))?;
        }
        let mut seen = HashSet::new();
        for oid in have_oids {
            if seen.insert(oid.as_str()) && git_has_object_in(repo, oid) {
                writeln!(stdin, "^{oid}").map_err(|e| format!("pack-objects stdin: {e}"))?;
            }
        }
    }

    let out = child
        .wait_with_output()
        .map_err(|e| format!("git pack-objects wait: {e}"))?;
    if !out.status.success() {
        return Err(format!("git pack-objects failed ({})", out.status));
    }
    Ok(out.stdout)
}

// ---------------------------------------------------------------------------
// pkt-lines
// ---------------------------------------------------------------------------

fn write_pkt_line(out: &mut Vec<u8>, data: &[u8]) {
    let total = data.len() + 4;
    out.extend_from_slice(format!("{total:04x}").as_bytes());
    out.extend_from_slice(data);
}

#[derive(Debug, PartialEq, Eq)]
enum Pkt<'a> {
    Flush,
    Data(&'a [u8]),
}

fn parse_pkt_lines(mut buf: &[u8]) -> Result<Vec<Pkt<'_>>, String> {
    let mut pkts = Vec::new();
    while !buf.is_empty() {
        if buf.len() < 4 {
            return Err("truncated pkt-line header".into());
        }
        let len_str = std::str::from_utf8(&buf[..4]).map_err(|_| "invalid pkt-line header".to_string())?;
        let len = usize::from_str_radix(len_str, 16).map_err(|_| format!("invalid pkt-line length {len_str:?}"))?;
        if len == 0 {
            pkts.push(Pkt::Flush);
            buf = &buf[4..];
            continue;
        }
        if len < 4 || len > buf.len() {
            return Err("invalid or truncated pkt-line payload".into());
        }
        pkts.push(Pkt::Data(&buf[4..len]));
        buf = &buf[len..];
    }
    Ok(pkts)
}

/// One pkt-line of a stream, or its clean end.
#[derive(Debug, PartialEq, Eq)]
enum PktIn<'a> {
    Flush,
    Data(&'a [u8]),
    Eof,
}

/// Reads pkt-lines off a stream, one at a time, each bounded by `PKT_MAX`.
/// The stream's own errors (a body cut short) pass through as errors; `Eof`
/// is only ever a clean end between two pkt-lines.
struct PktReader<R> {
    inner: R,
    buf: Vec<u8>,
    consumed: u64,
}

impl<R: Read> PktReader<R> {
    fn new(inner: R) -> Self {
        PktReader { inner, buf: Vec::new(), consumed: 0 }
    }

    /// Bytes read so far.
    fn consumed(&self) -> u64 {
        self.consumed
    }

    fn next(&mut self) -> Result<PktIn<'_>, String> {
        let mut head = [0u8; 4];
        let mut got = 0;
        while got < 4 {
            match self.inner.read(&mut head[got..]) {
                Ok(0) if got == 0 => return Ok(PktIn::Eof),
                Ok(0) => return Err("the response ended inside a pkt-line".into()),
                Ok(n) => got += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e.to_string()),
            }
        }
        if !head.iter().all(u8::is_ascii_hexdigit) {
            return Err("malformed pkt-line length".into());
        }
        let len = usize::from_str_radix(std::str::from_utf8(&head).unwrap_or(""), 16)
            .map_err(|_| "malformed pkt-line length".to_string())?;
        self.consumed += 4;
        if len == 0 {
            return Ok(PktIn::Flush);
        }
        if len < 4 {
            return Err(format!("unexpected pkt-line {len:04x} (protocol v0 has only data and flush)"));
        }
        if len > PKT_MAX {
            return Err(format!("pkt-line of {len} bytes exceeds the limit of {PKT_MAX}"));
        }
        self.buf.resize(len - 4, 0);
        self.inner.read_exact(&mut self.buf).map_err(|e| {
            if e.kind() == io::ErrorKind::UnexpectedEof && e.get_ref().is_none() {
                "the response ended inside a pkt-line".to_string()
            } else {
                e.to_string()
            }
        })?;
        self.consumed += (len - 4) as u64;
        Ok(PktIn::Data(&self.buf))
    }
}

/// A pkt-line that is a line of text: UTF-8, its one trailing LF taken off.
fn pkt_text(data: &[u8]) -> Result<&str, String> {
    let text = std::str::from_utf8(data).map_err(|_| "a pkt-line that should be text is not UTF-8".to_string())?;
    Ok(text.strip_suffix('\n').unwrap_or(text))
}

/// Parses smart-HTTP `info/refs?service=git-receive-pack` pkt-line response into `(oid, refname)` pairs.
fn parse_info_refs_pkt(body: &[u8]) -> Result<Vec<(String, String)>, String> {
    let pkts = parse_pkt_lines(body)?;
    let mut refs = Vec::new();
    let mut idx = 0;
    if let Some(Pkt::Data(first)) = pkts.first() {
        let text = String::from_utf8_lossy(first);
        if text.starts_with("# service=") {
            idx = 1;
            if matches!(pkts.get(idx), Some(Pkt::Flush)) {
                idx += 1;
            }
        }
    }
    for pkt in &pkts[idx..] {
        match pkt {
            Pkt::Flush => break,
            Pkt::Data(data) => {
                let raw = data.split(|&b| b == 0).next().unwrap_or(data);
                let line = std::str::from_utf8(raw)
                    .map_err(|_| "non-UTF8 ref line".to_string())?
                    .trim_end_matches(['\r', '\n']);
                let Some((oid, name)) = line.split_once(' ') else {
                    return Err(format!("malformed ref line: {line:?}"));
                };
                if oid.len() == 64 && is_valid_oid(oid) {
                    return Err("sha256 repositories are not supported (64-digit object ids)".into());
                }
                if !is_sha1_oid(oid) {
                    return Err(format!("malformed oid in ref line: {:?}", printable(oid, 80)));
                }
                if name == "capabilities^{}" && is_zero_oid(oid) {
                    continue;
                }
                // Each name goes on a line of its own to Git: one that is not a
                // well-formed ref name (a newline in it, say) is not listed, as
                // `list` does on the fetch side.
                if !is_listable_refname(name) {
                    continue;
                }
                refs.push((oid.to_string(), name.to_string()));
            }
        }
    }
    Ok(refs)
}

#[derive(Default)]
struct ReceiveReport {
    unpack_err: Option<String>,
    refs: BTreeMap<String, Result<(), String>>,
}

fn parse_receive_pack_report(body: &[u8]) -> Result<ReceiveReport, String> {
    let pkts = parse_pkt_lines(body)?;
    let mut report = ReceiveReport::default();
    for pkt in pkts {
        let Pkt::Data(raw) = pkt else { continue };
        let line = std::str::from_utf8(raw)
            .map_err(|_| "non-UTF8 receive-pack status".to_string())?
            .trim_end_matches(['\r', '\n']);
        if let Some(status) = line.strip_prefix("unpack ") {
            if status != "ok" {
                report.unpack_err = Some(format!("unpack {}", printable(status, 200)));
            }
        } else if let Some(ref_name) = line.strip_prefix("ok ") {
            report.refs.insert(ref_name.to_string(), Ok(()));
        } else if let Some(rest) = line.strip_prefix("ng ") {
            let (ref_name, why) = rest.split_once(' ').unwrap_or((rest, "rejected"));
            // Written to Git on a line of its own: nothing of the server's may end
            // that line early or begin another.
            report.refs.insert(ref_name.to_string(), Err(printable(why, 200)));
        }
    }
    Ok(report)
}

// ---------------------------------------------------------------------------
// HTTP/1.1 over the capability socket
// ---------------------------------------------------------------------------

/// A response whose head has been read and whose body has not.
struct HttpResponse<R> {
    status: u16,
    /// `Capability-Refusal: <word>`: the gateway itself refused the call.
    refusal: Option<String>,
    body: Body<R>,
}

/// Where the reader stands in a response body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framing {
    /// `Content-Length`: this many bytes are still to come.
    Length(u64),
    /// Chunked: a chunk-size line is next.
    ChunkSize,
    /// Chunked: this many bytes of the current chunk are still to come.
    ChunkData(u64),
    /// Chunked: the CRLF that ends a chunk's data is next.
    ChunkEnd,
    /// Neither: the body is whatever comes before the connection closes, so
    /// its end proves nothing. Never accepted where a pack is read.
    UntilClose,
    /// The body is over, and it ended where its framing said it would.
    Done,
}

/// A response body, read incrementally. `read` returns `Ok(0)` only at the
/// end the framing declared: a `Content-Length` body that stops short, or a
/// chunked one without its last-chunk and final CRLF, is an error.
struct Body<R> {
    inner: R,
    state: Framing,
}

impl<R: BufRead> Body<R> {
    /// Whether the body's end is declared (a length, or chunked).
    fn is_delimited(&self) -> bool {
        self.state != Framing::UntilClose
    }
}

fn cut_short(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, format!("the response was cut short ({what})"))
}

fn bad_framing(what: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

impl<R: BufRead> Read for Body<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            match self.state {
                Framing::Done => return Ok(0),
                Framing::Length(0) => self.state = Framing::Done,
                Framing::Length(left) => {
                    let want = buf.len().min(usize::try_from(left).unwrap_or(usize::MAX));
                    let n = self.inner.read(&mut buf[..want])?;
                    if n == 0 {
                        return Err(cut_short(&format!("{left} bytes of its Content-Length are missing")));
                    }
                    self.state = Framing::Length(left - n as u64);
                    return Ok(n);
                }
                Framing::ChunkSize => {
                    let line = read_line_bounded(&mut self.inner, HTTP_CHUNK_LINE_MAX, "a chunk size")?;
                    let digits = line.split(|&b| b == b';').next().unwrap_or(&[]).trim_ascii();
                    if digits.is_empty() || digits.len() > 16 || !digits.iter().all(u8::is_ascii_hexdigit) {
                        return Err(bad_framing("malformed chunk size".into()));
                    }
                    let size = u64::from_str_radix(std::str::from_utf8(digits).unwrap_or(""), 16)
                        .map_err(|_| bad_framing("malformed chunk size".into()))?;
                    if size > 0 {
                        self.state = Framing::ChunkData(size);
                        continue;
                    }
                    // The last chunk: trailers (none are used), then the
                    // empty line that is the body's true end.
                    let mut budget = HTTP_CHUNK_LINE_MAX;
                    loop {
                        let trailer = read_line_bounded(&mut self.inner, budget, "the end of the chunked body")?;
                        if trailer.is_empty() {
                            break;
                        }
                        budget = budget.saturating_sub(trailer.len() + 2);
                    }
                    self.state = Framing::Done;
                }
                Framing::ChunkData(left) => {
                    let want = buf.len().min(usize::try_from(left).unwrap_or(usize::MAX));
                    let n = self.inner.read(&mut buf[..want])?;
                    if n == 0 {
                        return Err(cut_short("a chunk is incomplete"));
                    }
                    self.state = if left == n as u64 { Framing::ChunkEnd } else { Framing::ChunkData(left - n as u64) };
                    return Ok(n);
                }
                Framing::ChunkEnd => {
                    let line = read_line_bounded(&mut self.inner, 0, "the end of a chunk").map_err(|e| {
                        if e.kind() == io::ErrorKind::InvalidData {
                            bad_framing("malformed chunk: no CRLF after its data".into())
                        } else {
                            e
                        }
                    })?;
                    if !line.is_empty() {
                        return Err(bad_framing("malformed chunk: no CRLF after its data".into()));
                    }
                    self.state = Framing::ChunkSize;
                }
                Framing::UntilClose => {
                    // As this helper always read such a body: to the close,
                    // a reset after the last byte included.
                    return Ok(self.inner.read(buf).unwrap_or(0));
                }
            }
        }
    }
}

/// One line, without its CRLF (or bare LF), of at most `max` bytes. The
/// connection closing before the line's end is a cut, not an end.
fn read_line_bounded<R: BufRead>(r: &mut R, max: usize, what: &str) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    r.by_ref().take(max as u64 + 2).read_until(b'\n', &mut line)?;
    if line.last() != Some(&b'\n') {
        if line.len() >= max + 2 {
            return Err(bad_framing(format!("{what} is too long")));
        }
        return Err(cut_short(&format!("in {what}")));
    }
    line.pop();
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    if line.len() > max {
        return Err(bad_framing(format!("{what} is too long")));
    }
    Ok(line)
}

/// Reads a response's status line and headers (at most `HTTP_HEAD_MAX` in
/// all) and leaves the reader at the first byte of the body.
fn read_response_head<R: BufRead>(mut r: R) -> Result<HttpResponse<R>, String> {
    let mut budget = HTTP_HEAD_MAX;
    let mut head_line = |r: &mut R| -> Result<String, String> {
        // A line costs its bytes and its CRLF, and the head has a budget.
        let room = budget.checked_sub(2).ok_or("the response head is too long")?;
        let line = read_line_bounded(r, room, "the response head").map_err(|e| e.to_string())?;
        budget = room - line.len();
        String::from_utf8(line).map_err(|_| "non-UTF8 HTTP headers".to_string())
    };

    let status_line = head_line(&mut r)?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    let status: u16 = parts
        .next()
        .filter(|s| s.len() == 3)
        .and_then(|s| s.parse().ok())
        .filter(|_| version.starts_with("HTTP/1."))
        .ok_or_else(|| format!("malformed HTTP status line: {:?}", printable(&status_line, 120)))?;

    let mut chunked = false;
    let mut content_len: Option<u64> = None;
    let mut refusal = None;
    loop {
        let line = head_line(&mut r)?;
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(format!("malformed HTTP header: {:?}", printable(&line, 120)));
        };
        let value = value.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            if !value.rsplit(',').next().unwrap_or("").trim().eq_ignore_ascii_case("chunked") {
                return Err(format!("unsupported Transfer-Encoding: {:?}", printable(value, 80)));
            }
            chunked = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            let len: u64 = value
                .parse()
                .ok()
                .filter(|_| value.bytes().all(|b| b.is_ascii_digit()))
                .ok_or_else(|| format!("malformed Content-Length: {:?}", printable(value, 80)))?;
            if content_len.is_some_and(|prev| prev != len) {
                return Err("conflicting Content-Length headers".into());
            }
            content_len = Some(len);
        } else if name.eq_ignore_ascii_case("content-encoding") {
            // Nothing was asked for but the bytes themselves.
            if !value.is_empty() && !value.eq_ignore_ascii_case("identity") {
                return Err(format!("unsupported Content-Encoding: {:?}", printable(value, 80)));
            }
        } else if name.eq_ignore_ascii_case("capability-refusal") {
            refusal = Some(value.to_string());
        }
    }
    let state = if chunked {
        Framing::ChunkSize
    } else if let Some(len) = content_len {
        Framing::Length(len)
    } else {
        Framing::UntilClose
    };
    Ok(HttpResponse { status, refusal, body: Body { inner: r, state } })
}

/// Sends one request on a new connection to the capability socket and reads
/// the head of the response. A request always has a `Content-Length` when it
/// has a body, and never a `Transfer-Encoding`, `Content-Encoding` or
/// `Git-Protocol` header.
fn http_open(
    sock_path: &Path,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Result<HttpResponse<BufReader<UnixStream>>, String> {
    let stream = UnixStream::connect(sock_path)
        .map_err(|e| format!("connect {}: {e}", sock_path.display()))?;
    let mut req = format!("{method} {target} HTTP/1.1\r\nHost: cap\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");
    // A server may answer (413, a refusal) and close before it has read the
    // whole request: a failed write is only the error if no answer follows.
    let mut out = &stream;
    let mut write_err: Option<String> = None;
    if let Err(e) = out.write_all(req.as_bytes()) {
        write_err = Some(format!("write http head: {e}"));
    } else if let Some(b) = body {
        if let Err(e) = out.write_all(b) {
            write_err = Some(format!("write http body: {e}"));
        }
    }
    if write_err.is_none() {
        if let Err(e) = out.flush() {
            write_err = Some(format!("flush http req: {e}"));
        }
    }
    match read_response_head(BufReader::with_capacity(64 << 10, stream)) {
        Ok(resp) => Ok(resp),
        Err(head_err) => Err(write_err.unwrap_or(head_err)),
    }
}

/// A whole body into memory, when it is known to be small: at most `max`.
fn read_capped<R: Read>(body: &mut R, max: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    body.take(max as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("read http response: {e}"))?;
    if out.len() > max {
        return Err(format!("http response exceeds {} MiB", max >> 20));
    }
    Ok(out)
}

/// A response that is not `200`, as one line for a person: the status, and
/// when the gateway itself refused (`Capability-Refusal: <word>`, with a
/// JSON body `{"error": "<word>", "message": "..."}`) the word and the
/// message; otherwise the start of whatever the body says.
fn http_failure<R: BufRead>(what: &str, resp: HttpResponse<R>) -> String {
    http_failure_in(None, what, resp)
}

/// The most of the creator's hint that is shown, in bytes.
const HINT_MAX: usize = 512;

/// What a ref is told when the gateway refused the call it was sent in: the status, and the
/// gateway's closed word when it sent one that is a plain word (`HTTP 403 scope`, `HTTP 429
/// quota`). Never one of the words Git maps (`fetch first` and the rest): it starts `HTTP `.
fn refused_status(status: u16, word: Option<&str>) -> String {
    match word.filter(|w| !w.is_empty() && w.len() <= 32 && w.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')) {
        Some(word) => format!("HTTP {status} {word}"),
        None => format!("HTTP {status}"),
    }
}

/// `cap.<capability>.hint` from the git configuration of `repo` (of the current
/// directory when `None`), as git's effective configuration has it (`git config --get`:
/// of several values the last wins, so the checkout's own beats the user's beats the
/// system's): the sandbox creator's advice for what only the creator knows. Sanitised and cut to `HINT_MAX` bytes;
/// `None` when it is unset or empty, or git cannot say. It changes no decision
/// and is sent nowhere.
fn creator_hint(repo: Option<&Path>, capability: &str) -> Option<String> {
    let out = git_command(repo)
        .args(["config", "-z", "--get", &format!("cap.{capability}.hint")])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())?;
    let first = out.stdout.split(|&b| b == 0).next().unwrap_or_default();
    let text = String::from_utf8_lossy(first);
    let mut end = text.len().min(HINT_MAX);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let shown = printable(text[..end].trim(), usize::MAX);
    let shown = shown.trim();
    (!shown.is_empty()).then(|| shown.to_string())
}

/// The helper's own advice for a refusal word a caller can act on: one fixed line each
/// (as fixed as the gateway's sentences: nothing of the host, the key or the call in one).
/// `scope` and `not_granted` have the creator's hint instead; the rest say nothing.
/// `gateway_unavailable` has none on purpose: its two sentences already say whether the call
/// was sent on, and one hint for the word would be false for one of them.
fn word_hint(word: &str) -> Option<&'static str> {
    match word {
        "key_failed" => Some("the key behind this capability could not be used; its holder must renew it (for a capability of your own: hostside renew BOX)"),
        _ => None,
    }
}

/// `http_failure`, reading the creator's hint from `repo`. A refusal by the gateway
/// of `git.fetch` or `git.push` is followed by a second line, the hint, if the
/// creator set one or the word is one the helper can advise on itself.
fn http_failure_in<R: BufRead>(repo: Option<&Path>, what: &str, resp: HttpResponse<R>) -> String {
    let HttpResponse { status, refusal, body } = resp;
    // Only after the refusals that mean "not this way": a grant withdrawn, a rate limit or
    // an upstream error are not what the creator's advice is about.
    let creator = refusal
        .as_deref()
        .filter(|word| status == 403 && matches!(*word, "scope" | "not_granted"))
        .and(what.split(' ').next().filter(|c| matches!(*c, "git.fetch" | "git.push")))
        .and_then(|c| creator_hint(repo, c))
        .map(|h| format!("\ngit-remote-cap: hint: {h}"));
    // The helper's own one-line advice for a word it can act on, when the creator's has
    // none to say about it.
    let hint = creator
        .or_else(|| refusal.as_deref().and_then(word_hint).map(|h| format!("\ngit-remote-cap: hint: {h}")))
        .unwrap_or_default();
    let mut raw = Vec::new();
    let _ = body.take(ERROR_BODY_MAX).read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw);
    match refusal {
        Some(word) => {
            let word = printable(&word, 64);
            match json_string_field(&text, "message") {
                Some(message) => format!(
                    "{what}: HTTP {status}: refused by the capability gateway: {word}: {}{hint}",
                    printable(&message, 512)
                ),
                None => format!("{what}: HTTP {status}: refused by the capability gateway: {word}{hint}"),
            }
        }
        None => {
            let said = printable(text.trim(), 200);
            if said.is_empty() {
                format!("{what}: HTTP {status}")
            } else {
                format!("{what}: HTTP {status}: {said}")
            }
        }
    }
}

/// Characters that print as nothing or that reorder what is around them: the zero-width
/// and direction marks U+200B-U+200F, the embeddings and overrides U+202A-U+202E, the
/// word joiner to the isolates U+2060-U+2069, and the byte order mark U+FEFF.
fn is_invisible(c: char) -> bool {
    matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}')
}

/// Text from the other side, made safe to print: control characters and `is_invisible` ones become
/// blanks, and it is cut to `max` characters.
fn printable(text: &str, max: usize) -> String {
    let mut out: String = text.chars().take(max).map(|c| if c.is_control() || is_invisible(c) { ' ' } else { c }).collect();
    if text.chars().count() > max {
        out.push_str("...");
    }
    out
}

/// The string value of `key` in a JSON object: enough of a parser for the
/// gateway's `{"error": "...", "message": "..."}`, and `None` for anything
/// it does not understand.
fn json_string_field(text: &str, key: &str) -> Option<String> {
    let mut p = JsonScan { bytes: text.as_bytes(), at: 0 };
    p.skip_ws();
    p.expect(b'{')?;
    loop {
        p.skip_ws();
        let name = p.string()?;
        p.skip_ws();
        p.expect(b':')?;
        p.skip_ws();
        if p.peek()? == b'"' {
            let value = p.string()?;
            if name == key {
                return Some(value);
            }
        } else {
            p.skip_value()?;
        }
        p.skip_ws();
        p.expect(b',')?;
    }
}

struct JsonScan<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl JsonScan<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.at += 1;
        Some(b)
    }

    fn expect(&mut self, b: u8) -> Option<()> {
        (self.bump()? == b).then_some(())
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.at += 1;
        }
    }

    fn string(&mut self) -> Option<String> {
        self.expect(b'"')?;
        let mut out = Vec::new();
        loop {
            match self.bump()? {
                b'"' => return String::from_utf8(out).ok(),
                b'\\' => match self.bump()? {
                    b'n' => out.push(b'\n'),
                    b't' => out.push(b'\t'),
                    b'r' => out.push(b'\r'),
                    b'b' => out.push(0x08),
                    b'f' => out.push(0x0c),
                    b'u' => {
                        let hex = self.bytes.get(self.at..self.at + 4)?;
                        self.at += 4;
                        let code = u32::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?;
                        // A lone surrogate half has no character: show a mark.
                        let c = char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER);
                        out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                    }
                    other => out.push(other), // `\"`, `\\`, `\/`
                },
                b => out.push(b),
            }
        }
    }

    /// Steps over a value that is not a string: a number, a literal, or an
    /// object or array with whatever it holds.
    fn skip_value(&mut self) -> Option<()> {
        let mut depth = 0usize;
        loop {
            match self.peek()? {
                b'"' => {
                    self.string()?;
                }
                b'{' | b'[' => {
                    depth += 1;
                    self.at += 1;
                }
                b'}' | b']' if depth > 0 => {
                    depth -= 1;
                    self.at += 1;
                    if depth == 0 {
                        return Some(());
                    }
                }
                b',' | b'}' | b']' if depth == 0 => return Some(()),
                _ => self.at += 1,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const C: &str = "cccccccccccccccccccccccccccccccccccccccc";

    fn remote(owner: &str, repo: &str) -> Remote {
        Remote { stem: None, owner: owner.into(), repo: repo.into() }
    }

    fn pkts(lines: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        for line in lines {
            if line.is_empty() {
                out.extend_from_slice(b"0000");
            } else {
                write_pkt_line(&mut out, line);
            }
        }
        out
    }

    fn temp_dir(tag: &str) -> PathBuf {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = env::temp_dir().join(format!(
            "hostside-git-remote-cap-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn url_validation() {
        assert_eq!(parse_github_url("github/octo/repo").unwrap(), remote("octo", "repo"));
        assert_eq!(parse_github_url("cap::github/octo/repo").unwrap(), remote("octo", "repo"));
        // With or without `.git`: the same repository, sent without.
        assert_eq!(parse_github_url("cap::github/octo/repo.git").unwrap(), remote("octo", "repo"));
        // At most one `.git` is stripped.
        assert_eq!(parse_github_url("github/octo/repo.git.git").unwrap(), remote("octo", "repo.git"));
        assert_eq!(parse_github_url("github/Octo-1/a_b.c-d").unwrap(), remote("Octo-1", "a_b.c-d"));
        assert_eq!(parse_github_url("github/octo/re..po").unwrap(), remote("octo", "re..po"));
        let long = "r".repeat(128);
        assert_eq!(parse_github_url(&format!("github/octo/{long}")).unwrap(), remote("octo", &long));
        assert_eq!(parse_github_url(&format!("github/octo/{long}.git")).unwrap(), remote("octo", &long));

        let r = remote("octo", "repo");
        assert_eq!(r.fetch_base().unwrap(), "/call/git.fetch/octo/repo");
        assert_eq!(r.push_base().unwrap(), "/call/git.push/octo/repo");

        // Another first segment is a stem (proposal 0016, `R-89`), never `github`'s pair.
        assert_eq!(parse_github_url("gitlab/octo/repo").unwrap().fetch_base().unwrap(), "/call/gitlab.fetch/octo/repo");

        let too_long = format!("github/octo/{}", "r".repeat(129));
        let owner_too_long = format!("github/{}/repo", "o".repeat(129));
        for bad in [
            "",
            "github",
            "github/octo",
            "github/octo/",
            "github//repo",
            "github/octo/repo/extra",
            "https://github.com/octo/repo",
            "github/../repo",
            "github/octo/..",
            "github/./repo",
            "github/octo/.",
            "github/octo/.git",
            "github/octo/..git",
            "github/octo/...git",
            "github/octo/repo?foo=bar",
            "github/octo/repo#frag",
            "github/octo@evil/repo",
            "github/octo\\evil/repo",
            "github/octo/re\x07po",
            "github/octo/re po",
            "github/octo/re%2fpo",
            "github/octo/re+po",
            "github/octo/re~po",
            "github/oct\u{e9}/repo",
            too_long.as_str(),
            owner_too_long.as_str(),
        ] {
            assert!(parse_github_url(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn stem_remote_routes_and_invalid_forms() {
        // Proposal 0016, `R-89`: any stem, whoever supplies the pair.
        let r = parse_github_url("cap::repo/example-org/app.git").unwrap();
        assert_eq!(r.stem.as_deref(), Some("repo"));
        assert_eq!(r.fetch_base().unwrap(), "/call/repo.fetch/example-org/app");
        assert_eq!(r.push_base().unwrap(), "/call/repo.push/example-org/app");
        let dotted = parse_github_url("cap::team.forge/o/r").unwrap();
        assert_eq!(dotted.fetch_base().unwrap(), "/call/team.forge.fetch/o/r");
        // `own.` has no meaning of its own: `own.repo` is a stem like any other, for a pair a
        // client named `own.repo.fetch` and `own.repo.push`.
        let r = parse_github_url("cap::own.repo/example-org/app.git").unwrap();
        assert_eq!(r.stem.as_deref(), Some("own.repo"));
        assert_eq!(r.fetch_base().unwrap(), "/call/own.repo.fetch/example-org/app");
        for url in ["cap::Repo/o/r", "cap::.repo/o/r", "cap::-repo/o/r", "cap::re po/o/r", "cap::repo/o", "cap::/o/r", "cap::repo/o/r/x"] {
            assert_eq!(parse_github_url(url).unwrap_err(), "invalid url: expected cap::github/<owner>/<repo> or cap::<stem>/<owner>/<repo>", "{url}");
        }
        let valid = format!("{}/o/r", "x".repeat(58));
        assert!(parse_github_url(&valid).is_ok());
        let push_only = parse_github_url(&format!("{}/o/r", "x".repeat(59))).unwrap();
        assert_eq!(push_only.push_base().unwrap().split('/').nth(2).unwrap().len(), 64);
        assert_eq!(push_only.fetch_base().unwrap_err(), "fetch capability name exceeds 64 bytes");
        assert_eq!(list_for_fetch(Path::new("/no-such-socket"), &push_only).unwrap_err(), "fetch capability name exceeds 64 bytes");
        assert_ne!(list_for_push(Path::new("/no-such-socket"), &push_only).err().unwrap(), "fetch capability name exceeds 64 bytes");
        assert!(parse_github_url(&format!("{}/o/r", "x".repeat(60))).is_err());
        // `github` is not a stem (`K-163`): the pair `git.fetch` and `git.push`.
        let github = parse_github_url("cap::github/o/r").unwrap();
        assert_eq!(github.stem, None);
        assert_eq!(github.fetch_base().unwrap(), "/call/git.fetch/o/r");
        assert_eq!(github.push_base().unwrap(), "/call/git.push/o/r");
    }

    #[test]
    fn pkt_line_ref_parsing() {
        let mut pkt = Vec::new();
        write_pkt_line(&mut pkt, b"# service=git-receive-pack\n");
        pkt.extend_from_slice(b"0000");
        write_pkt_line(
            &mut pkt,
            b"1111111111111111111111111111111111111111 refs/heads/main\0report-status delete-refs\n",
        );
        write_pkt_line(
            &mut pkt,
            b"2222222222222222222222222222222222222222 refs/tags/v1.0\n",
        );
        pkt.extend_from_slice(b"0000");

        let refs = parse_info_refs_pkt(&pkt).unwrap();
        assert_eq!(
            refs,
            vec![
                ("1111111111111111111111111111111111111111".into(), "refs/heads/main".into()),
                ("2222222222222222222222222222222222222222".into(), "refs/tags/v1.0".into()),
            ]
        );

        let mut empty_pkt = Vec::new();
        write_pkt_line(&mut empty_pkt, b"# service=git-receive-pack\n");
        empty_pkt.extend_from_slice(b"0000");
        write_pkt_line(
            &mut empty_pkt,
            format!("{ZERO_OID_SHA1} capabilities^{{}}\0report-status\n").as_bytes(),
        );
        empty_pkt.extend_from_slice(b"0000");
        assert!(parse_info_refs_pkt(&empty_pkt).unwrap().is_empty());

        let mut sha256_pkt = Vec::new();
        let oid256 = "a".repeat(64);
        write_pkt_line(&mut sha256_pkt, format!("{oid256} refs/heads/main\n").as_bytes());
        sha256_pkt.extend_from_slice(b"0000");
        // As on the fetch side: a sha256 repository is refused by name, not sent a broken push.
        assert!(parse_info_refs_pkt(&sha256_pkt).unwrap_err().contains("sha256"));
        let mut upper_pkt = Vec::new();
        write_pkt_line(&mut upper_pkt, format!("{} refs/heads/main\n", "A".repeat(40)).as_bytes());
        upper_pkt.extend_from_slice(b"0000");
        assert!(parse_info_refs_pkt(&upper_pkt).is_err(), "Git writes object ids in lowercase");

        let mut bad_oid_pkt = Vec::new();
        write_pkt_line(&mut bad_oid_pkt, b"--evil refs/heads/main\n");
        bad_oid_pkt.extend_from_slice(b"0000");
        assert!(parse_info_refs_pkt(&bad_oid_pkt).is_err());
    }

    #[test]
    fn upload_advert_with_symref_and_peeled_tags() {
        let first = format!(
            "{A} HEAD\0multi_ack thin-pack side-band side-band-64k ofs-delta shallow no-progress \
             symref=HEAD:refs/heads/trunk object-format=sha1 agent=git/2.43.0\n"
        );
        let body = pkts(&[
            b"# service=git-upload-pack\n",
            b"",
            first.as_bytes(),
            format!("{B} refs/heads/main\n").as_bytes(),
            format!("{A} refs/heads/trunk\n").as_bytes(),
            format!("{C} refs/tags/v1.0\n").as_bytes(),
            format!("{A} refs/tags/v1.0^{{}}\n").as_bytes(),
            b"",
        ]);
        let advert = parse_upload_advert(&body[..]).unwrap();
        assert_eq!(
            advert.refs,
            vec![
                (A.to_string(), "HEAD".to_string()),
                (B.to_string(), "refs/heads/main".to_string()),
                (A.to_string(), "refs/heads/trunk".to_string()),
                (C.to_string(), "refs/tags/v1.0".to_string()),
                (A.to_string(), "refs/tags/v1.0^{}".to_string()),
            ]
        );
        assert_eq!(advert.head_symref.as_deref(), Some("refs/heads/trunk"));
        assert!(advert.caps.iter().any(|c| c == "side-band-64k"));
        assert!(advert.caps.iter().any(|c| c == "shallow"));
        // The peeled line stays, right after its tag: it is how git knows to
        // follow an annotated tag to a commit it has fetched.
        assert_eq!(
            format_fetch_list(&advert),
            format!(
                "@refs/heads/trunk HEAD\n{B} refs/heads/main\n{A} refs/heads/trunk\n\
                 {C} refs/tags/v1.0\n{A} refs/tags/v1.0^{{}}\n\n"
            )
        );
    }

    #[test]
    fn upload_advert_head_without_a_listed_symref_target_stays_an_oid() {
        // Detached, or a symref whose target is not advertised.
        let detached = pkts(&[
            b"# service=git-upload-pack\n",
            b"",
            format!("{A} HEAD\0side-band-64k\n").as_bytes(),
            format!("{B} refs/heads/main\n").as_bytes(),
            b"",
        ]);
        let advert = parse_upload_advert(&detached[..]).unwrap();
        assert_eq!(advert.head_symref, None);
        assert_eq!(format_fetch_list(&advert), format!("{A} HEAD\n{B} refs/heads/main\n\n"));

        let hidden = pkts(&[
            b"# service=git-upload-pack\n",
            b"",
            format!("{A} HEAD\0side-band-64k symref=HEAD:refs/heads/hidden\n").as_bytes(),
            format!("{B} refs/heads/main\n").as_bytes(),
            b"",
        ]);
        let advert = parse_upload_advert(&hidden[..]).unwrap();
        assert_eq!(format_fetch_list(&advert), format!("{A} HEAD\n{B} refs/heads/main\n\n"));

        // A symref target that is no ref name is never written out.
        let evil = pkts(&[
            b"# service=git-upload-pack\n",
            b"",
            format!("{A} HEAD\0side-band-64k symref=HEAD:refs/heads/x\nevil\n").as_bytes(),
            b"",
        ]);
        let advert = parse_upload_advert(&evil[..]).unwrap();
        assert_eq!(advert.head_symref, None);
        assert_eq!(format_fetch_list(&advert), format!("{A} HEAD\n\n"));
    }

    #[test]
    fn upload_advert_of_an_empty_repository_lists_nothing() {
        let body = pkts(&[
            b"# service=git-upload-pack\n",
            b"",
            format!("{ZERO_OID_SHA1} capabilities^{{}}\0multi_ack side-band-64k shallow object-format=sha1\n").as_bytes(),
            b"",
        ]);
        let advert = parse_upload_advert(&body[..]).unwrap();
        assert!(advert.refs.is_empty());
        assert_eq!(advert.head_symref, None);
        assert!(advert.caps.iter().any(|c| c == "side-band-64k"));
        assert_eq!(format_fetch_list(&advert), "\n");

        // And a server that advertises nothing at all.
        let bare = pkts(&[b"# service=git-upload-pack\n", b"", b""]);
        assert_eq!(format_fetch_list(&parse_upload_advert(&bare[..]).unwrap()), "\n");
    }

    #[test]
    fn upload_advert_refusals() {
        let err = |lines: &[&[u8]]| parse_upload_advert(&pkts(lines)[..]).unwrap_err();

        // sha256, by capability and by the length of the ids.
        let oid256 = "a".repeat(64);
        let e = err(&[
            b"# service=git-upload-pack\n",
            b"",
            format!("{oid256} HEAD\0side-band-64k object-format=sha256\n").as_bytes(),
            b"",
        ]);
        assert!(e.contains("sha256"), "{e}");
        let e = err(&[b"# service=git-upload-pack\n", b"", format!("{oid256} HEAD\n").as_bytes(), b""]);
        assert!(e.contains("sha256"), "{e}");
        let e = err(&[
            b"# service=git-upload-pack\n",
            b"",
            format!("{ZERO_OID_SHA256} capabilities^{{}}\0object-format=sha256\n").as_bytes(),
            b"",
        ]);
        assert!(e.contains("sha256"), "{e}");

        // Not the smart protocol, or the wrong service.
        assert!(err(&[format!("{A} refs/heads/main\n").as_bytes(), b""]).contains("smart-HTTP"));
        assert!(err(&[b"# service=git-receive-pack\n", b"", b""]).contains("smart-HTTP"));
        assert!(parse_upload_advert(&b""[..]).unwrap_err().contains("smart-HTTP"));

        // A shallow remote, an id that is no id, an uppercase id, a second
        // capability list, a truncated advertisement, trailing bytes.
        let shallow = format!("shallow {B}\n");
        let head = format!("{A} HEAD\0side-band-64k\n");
        assert!(err(&[b"# service=git-upload-pack\n", b"", head.as_bytes(), shallow.as_bytes(), b""])
            .contains("shallow"));
        assert!(err(&[b"# service=git-upload-pack\n", b"", b"--evil refs/heads/main\n", b""])
            .contains("malformed object id"));
        let upper = format!("{} refs/heads/main\n", A.to_uppercase());
        assert!(err(&[b"# service=git-upload-pack\n", b"", upper.as_bytes(), b""]).contains("malformed object id"));
        assert!(err(&[b"# service=git-upload-pack\n", b"", head.as_bytes(), head.as_bytes(), b""]).contains("NUL"));
        assert!(err(&[b"# service=git-upload-pack\n", b"", head.as_bytes()]).contains("without its flush"));
        assert!(err(&[b"# service=git-upload-pack\n", b"", head.as_bytes(), b"", b"more\n"])
            .contains("unexpected data"));
        assert!(err(&[b"# service=git-upload-pack\n", b"", b"ERR access denied\n", b""])
            .contains("remote error: access denied"));

        // A pkt-line with one of v2's special lengths, and one too long.
        let mut special = pkts(&[b"# service=git-upload-pack\n", b""]);
        special.extend_from_slice(b"0001");
        assert!(parse_upload_advert(&special[..]).unwrap_err().contains("0001"));
        let mut huge = pkts(&[b"# service=git-upload-pack\n", b""]);
        huge.extend_from_slice(b"fff1");
        huge.extend_from_slice(&vec![b'x'; 0xfff1 - 4]);
        assert!(parse_upload_advert(&huge[..]).unwrap_err().contains("exceeds the limit"));
    }

    #[test]
    fn upload_advert_never_lists_a_name_that_is_not_a_ref_name() {
        let body = pkts(&[
            b"# service=git-upload-pack\n",
            b"",
            format!("{A} HEAD\0side-band-64k\n").as_bytes(),
            format!("{B} refs/heads/x\n@refs/heads/evil HEAD\n").as_bytes(),
            format!("{B} refs/heads/with space\n").as_bytes(),
            format!("{B} refs/heads/..\n").as_bytes(),
            format!("{B} refs/heads/a.lock\n").as_bytes(),
            format!("{B} refs/heads/tab\there\n").as_bytes(),
            format!("{B} not-under-refs\n").as_bytes(),
            format!("{B} .have\n").as_bytes(),
            format!("{B} refs/heads/gr\u{fc}n\n").as_bytes(),
            &[B.as_bytes(), b" refs/heads/latin\xfc\n"].concat(),
            format!("{C} refs/heads/ok\n").as_bytes(),
            format!("{B} refs/heads/ok\n").as_bytes(), // a second line for one name
            // Peeled lines that peel nothing listed: of a name that was
            // refused, of a ref that is not the one before, of no ref.
            format!("{B} refs/tags/bad name\n").as_bytes(),
            format!("{A} refs/tags/bad name^{{}}\n").as_bytes(),
            format!("{A} refs/heads/gr\u{fc}n^{{}}\n").as_bytes(),
            format!("{A} ^{{}}\n").as_bytes(),
            format!("{B} refs/tags/v1\n").as_bytes(),
            format!("{A} refs/tags/v1^{{}}\n").as_bytes(),
            format!("{C} refs/tags/v1^{{}}\n").as_bytes(), // and a second peeling of one tag
            b"",
        ]);
        let advert = parse_upload_advert(&body[..]).unwrap();
        assert_eq!(
            advert.refs,
            vec![
                (A.to_string(), "HEAD".to_string()),
                (B.to_string(), "refs/heads/gr\u{fc}n".to_string()),
                (C.to_string(), "refs/heads/ok".to_string()),
                (B.to_string(), "refs/tags/v1".to_string()),
                (A.to_string(), "refs/tags/v1^{}".to_string()),
            ]
        );
        let listed = format_fetch_list(&advert);
        assert_eq!(listed.lines().count(), 6, "{listed:?}");
    }

    #[test]
    fn upload_request_layout() {
        let wants = vec![A.to_string(), B.to_string(), A.to_string()];
        let shallow: BTreeSet<String> = [C.to_string()].into();
        let haves = vec![C.to_string(), B.to_string(), "d".repeat(40)];
        let caps = ["side-band-64k", "ofs-delta", "agent=git-remote-cap"];
        let body = build_upload_request(&wants, &caps, &shallow, Some(3), &haves, FETCH_REQUEST_MAX).unwrap();
        let expected = pkts(&[
            format!("want {A} side-band-64k ofs-delta agent=git-remote-cap\n").as_bytes(),
            format!("want {B}\n").as_bytes(),
            format!("shallow {C}\n").as_bytes(),
            b"deepen 3\n",
            b"",
            format!("have {C}\n").as_bytes(),
            // B is wanted, so it is not also a have
            format!("have {}\n", "d".repeat(40)).as_bytes(),
            b"done\n",
        ]);
        assert_eq!(String::from_utf8(body).unwrap(), String::from_utf8(expected).unwrap());

        // A clone: wants, a flush, done.
        let body = build_upload_request(&wants[..1], &caps[..1], &BTreeSet::new(), None, &[], FETCH_REQUEST_MAX).unwrap();
        assert_eq!(body, pkts(&[format!("want {A} side-band-64k\n").as_bytes(), b"", b"done\n"]));

        // The haves are cut to the limit; the request always ends in done.
        let many: Vec<String> = (0..100_000).map(|i| format!("{i:040x}")).collect();
        let body = build_upload_request(&wants[..1], &caps, &BTreeSet::new(), None, &many, 64 << 10).unwrap();
        assert!(body.len() < 64 << 10 && body.len() > (64 << 10) - 60, "{}", body.len());
        assert!(body.ends_with(b"0009done\n"));

        // Wants that cannot fit are an error, never a truncated list.
        let e = build_upload_request(&many, &caps, &BTreeSet::new(), None, &[], FETCH_REQUEST_MAX).unwrap_err();
        assert!(e.contains("100000 wants"), "{e}");
        assert!(build_upload_request(&[], &caps, &BTreeSet::new(), None, &[], FETCH_REQUEST_MAX).is_err());
    }

    /// A side-band packet: the band, then the data.
    fn band(n: u8, data: &[u8]) -> Vec<u8> {
        let mut out = vec![n];
        out.extend_from_slice(data);
        out
    }

    fn demux(body: &[u8], deepen: bool) -> (Result<ShallowUpdate, String>, Vec<u8>, String) {
        let mut pack = Vec::new();
        let mut progress = Vec::new();
        let result = read_upload_pack_result(
            body,
            deepen,
            &mut |d| {
                pack.extend_from_slice(d);
                Ok(())
            },
            &mut progress,
        );
        (result, pack, String::from_utf8(progress).unwrap())
    }

    #[test]
    fn side_band_demux() {
        let body = pkts(&[
            b"NAK\n",
            &band(2, b"Enumerating objects: 3, done.\nCounting"),
            &band(1, b"PACK\0\0\0\x02"),
            &band(2, b" objects: 100%\r"),
            &band(1, b""), // a keep-alive
            &band(1, b"\0\0\0\x03rest-of-the-pack"),
            &band(2, b"Total 3\x1b[31m (delta 0)\n"),
            b"",
        ]);
        let (result, pack, progress) = demux(&body, false);
        assert_eq!(result.unwrap(), ShallowUpdate::default());
        assert_eq!(pack, b"PACK\0\0\0\x02\0\0\0\x03rest-of-the-pack");
        assert_eq!(
            progress,
            "remote: Enumerating objects: 3, done.\nremote: Counting objects: 100%\rremote: Total 3 [31m (delta 0)\n"
        );

        // An ACK instead of the NAK.
        let acked = pkts(&[format!("ACK {A}\n").as_bytes(), &band(1, b"PACK"), b""]);
        let (result, pack, _) = demux(&acked, false);
        assert!(result.is_ok());
        assert_eq!(pack, b"PACK");

        // Band 3 is the server's error.
        let fatal = pkts(&[b"NAK\n", &band(1, b"PACK"), &band(3, b"upload-pack: not our ref\n")]);
        let (result, _, _) = demux(&fatal, false);
        assert_eq!(result.unwrap_err(), "remote error: upload-pack: not our ref ");

        // So is an ERR line where the ACK should be.
        let (result, _, _) = demux(&pkts(&[b"ERR upload-pack: not our ref\n"]), false);
        assert_eq!(result.unwrap_err(), "remote error: upload-pack: not our ref");
    }

    #[test]
    fn side_band_stream_that_does_not_end_as_it_must_is_an_error() {
        // No flush after the pack: the response merely stopped.
        let no_flush = pkts(&[b"NAK\n", &band(1, b"PACK....")]);
        assert!(demux(&no_flush, false).0.unwrap_err().contains("before the end of the pack"));

        // Stopped inside a packet, and inside a packet's length.
        let mut inside = pkts(&[b"NAK\n"]);
        inside.extend_from_slice(b"0040\x01PACK");
        assert!(demux(&inside, false).0.unwrap_err().contains("inside a pkt-line"));
        let mut inside_len = pkts(&[b"NAK\n", &band(1, b"PACK")]);
        inside_len.extend_from_slice(b"00");
        assert!(demux(&inside_len, false).0.unwrap_err().contains("inside a pkt-line"));

        // Nothing at all, or a flush and no pack.
        assert!(demux(b"", false).0.is_err());
        assert!(demux(&pkts(&[b"NAK\n", b""]), false).0.unwrap_err().contains("no pack"));

        // Bytes after the final flush; a band that does not exist; text in
        // the middle of the bands; something that is neither ACK nor NAK.
        let trailing = pkts(&[b"NAK\n", &band(1, b"PACK"), b"", &band(1, b"more")]);
        assert!(demux(&trailing, false).0.unwrap_err().contains("after the end of the pack"));
        let band4 = pkts(&[b"NAK\n", &band(1, b"PACK"), &band(4, b"x"), b""]);
        assert!(demux(&band4, false).0.unwrap_err().contains("side-band"));
        let text = pkts(&[b"NAK\n", &band(1, b"PACK"), b"NAK\n", b""]);
        assert!(demux(&text, false).0.unwrap_err().contains("side-band"));
        assert!(demux(&pkts(&[b"hello\n", b""]), false).0.unwrap_err().contains("expected ACK or NAK"));

        // The pack's consumer failing stops the read.
        let body = pkts(&[b"NAK\n", &band(1, b"PACK"), b""]);
        let result = read_upload_pack_result(&body[..], false, &mut |_| Err("index-pack died".into()), &mut Vec::new());
        assert_eq!(result.unwrap_err(), "index-pack died");
    }

    #[test]
    fn shallow_list_is_read_only_when_a_depth_was_asked() {
        let body = pkts(&[
            format!("shallow {A}\n").as_bytes(),
            format!("shallow {B}\n").as_bytes(),
            format!("unshallow {C}\n").as_bytes(),
            b"",
            b"NAK\n",
            &band(1, b"PACK"),
            b"",
        ]);
        let (result, pack, _) = demux(&body, true);
        assert_eq!(
            result.unwrap(),
            ShallowUpdate { shallow: vec![A.into(), B.into()], unshallow: vec![C.into()] }
        );
        assert_eq!(pack, b"PACK");

        // Without a depth asked, a shallow line is not expected.
        assert!(demux(&body, false).0.unwrap_err().contains("expected ACK or NAK"));
        // With one, the list must be there, well-formed and complete.
        let none = pkts(&[b"NAK\n", &band(1, b"PACK"), b""]);
        assert!(demux(&none, true).0.unwrap_err().contains("expected shallow or unshallow"));
        let bad = pkts(&[b"shallow nonsense\n", b""]);
        assert!(demux(&bad, true).0.unwrap_err().contains("expected shallow or unshallow"));
        let cut = pkts(&[format!("shallow {A}\n").as_bytes()]);
        assert!(demux(&cut, true).0.unwrap_err().contains("inside the shallow list"));
        // An empty list is a list.
        let empty = pkts(&[b"", b"NAK\n", &band(1, b"PACK"), b""]);
        assert_eq!(demux(&empty, true).0.unwrap(), ShallowUpdate::default());
        // A list without end is not held: a server cannot make the helper keep what it likes.
        let line = pkts(&[format!("shallow {A}\n").as_bytes()]);
        let mut endless = line.repeat(SHALLOW_LINES_MAX);
        endless.extend_from_slice(&pkts(&[b"", b"NAK\n", &band(1, b"PACK"), b""]));
        assert!(demux(&endless, true).0.is_ok(), "as many as the bound are taken");
        let mut endless = line.repeat(SHALLOW_LINES_MAX + 1);
        endless.extend_from_slice(&pkts(&[b"", b"NAK\n", &band(1, b"PACK"), b""]));
        assert!(demux(&endless, true).0.unwrap_err().contains("longer than this helper takes"));
    }

    #[test]
    fn shallow_file_follows_the_servers_answer() {
        let dir = temp_dir("shallow");
        let path = dir.join("shallow");
        assert!(read_shallow_file(&path).unwrap().is_empty());

        // A shallow clone: the file appears, sorted, one id a line.
        let update = ShallowUpdate { shallow: vec![B.into(), A.into()], unshallow: vec![] };
        write_shallow_file(&path, &BTreeSet::new(), &update).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), format!("{A}\n{B}\n"));
        assert!(!dir.join("shallow.lock").exists());

        // Deepening: one root moves down.
        let old = read_shallow_file(&path).unwrap();
        let update = ShallowUpdate { shallow: vec![C.into()], unshallow: vec![A.into()] };
        write_shallow_file(&path, &old, &update).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), format!("{B}\n{C}\n"));

        // An unshallow of what was never shallow is refused; nothing changes.
        let old = read_shallow_file(&path).unwrap();
        let wrong = ShallowUpdate { shallow: vec![], unshallow: vec![A.into()] };
        assert!(write_shallow_file(&path, &old, &wrong).unwrap_err().contains("not shallow here"));
        assert_eq!(fs::read_to_string(&path).unwrap(), format!("{B}\n{C}\n"));

        // Another process holds the lock: an error, and the file untouched.
        fs::write(dir.join("shallow.lock"), "").unwrap();
        let update = ShallowUpdate { shallow: vec![A.into()], unshallow: vec![] };
        assert!(write_shallow_file(&path, &old, &update).unwrap_err().contains("cannot lock"));
        assert_eq!(fs::read_to_string(&path).unwrap(), format!("{B}\n{C}\n"));
        assert!(dir.join("shallow.lock").exists(), "a lock that is not ours is not removed");
        fs::remove_file(dir.join("shallow.lock")).unwrap();

        // Nothing new: nothing written (no lock is even taken).
        let same = ShallowUpdate { shallow: vec![B.into()], unshallow: vec![] };
        write_shallow_file(&path, &old, &same).unwrap();

        // Unshallowed entirely: no file at all, as Git leaves it.
        let all = ShallowUpdate { shallow: vec![], unshallow: vec![B.into(), C.into()] };
        write_shallow_file(&path, &old, &all).unwrap();
        assert!(!path.exists());
        assert!(!dir.join("shallow.lock").exists());

        // A shallow file that is not a list of ids is not guessed at.
        fs::write(&path, "not-an-oid\n").unwrap();
        assert!(read_shallow_file(&path).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pack_header_and_index_pack_output() {
        assert_eq!(pack_object_count(b"PACK\0\0\0\x02\0\0\0\0").unwrap(), 0);
        assert_eq!(pack_object_count(b"PACK\0\0\0\x02\0\0\x01\x02").unwrap(), 258);
        assert!(pack_object_count(b"JUNK\0\0\0\x02\0\0\0\x01").is_err());
        assert!(pack_object_count(b"PACK\0\0\0\x09\0\0\0\x01").is_err());

        assert_eq!(parse_index_pack_output(&format!("keep\t{A}\n")), Some((true, A.to_string())));
        assert_eq!(parse_index_pack_output(&format!("pack\t{A}\n")), Some((false, A.to_string())));
        assert_eq!(parse_index_pack_output("keep\t../../etc\n"), None);
        assert_eq!(parse_index_pack_output(""), None);

        // A pack of no objects starts no index-pack and asks for no lock.
        let mut sink = PackSink::new();
        sink.write(b"PACK\0\0\0\x02").unwrap();
        sink.write(b"\0\0\0\0").unwrap();
        sink.write(&[7u8; 20]).unwrap();
        assert!(sink.child.is_none());
        assert_eq!(sink.finish().unwrap(), None);

        // No pack at all, half a header, or an "empty" pack with a body.
        assert!(PackSink::new().finish().unwrap_err().contains("no pack"));
        let mut sink = PackSink::new();
        sink.write(b"PACK\0\0").unwrap();
        assert!(sink.finish().unwrap_err().contains("no pack"));
        let mut sink = PackSink::new();
        sink.write(b"PACK\0\0\0\x02\0\0\0\0").unwrap();
        sink.write(&[7u8; 21]).unwrap();
        assert!(sink.finish().unwrap_err().contains("malformed pack"));
        let mut sink = PackSink::new();
        assert!(sink.write(b"NOPE\0\0\0\x02\0\0\0\x01").unwrap_err().contains("PACK"));
    }

    fn response(raw: &[u8]) -> Result<HttpResponse<&[u8]>, String> {
        read_response_head(raw)
    }

    fn body_of(raw: &[u8]) -> io::Result<Vec<u8>> {
        let mut resp = response(raw).unwrap();
        let mut out = Vec::new();
        resp.body.read_to_end(&mut out)?;
        Ok(out)
    }

    /// Reads the body a byte at a time, as a slow stream would deliver it.
    fn body_bytewise(raw: &[u8]) -> io::Result<Vec<u8>> {
        struct OneByte<'a>(&'a [u8]);
        impl Read for OneByte<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let n = buf.len().min(self.0.len()).min(1);
                buf[..n].copy_from_slice(&self.0[..n]);
                self.0 = &self.0[n..];
                Ok(n)
            }
        }
        let mut resp = read_response_head(BufReader::with_capacity(1, OneByte(raw))).unwrap();
        let mut out = Vec::new();
        let mut one = [0u8; 1];
        loop {
            match resp.body.read(&mut one)? {
                0 => return Ok(out),
                _ => out.push(one[0]),
            }
        }
    }

    #[test]
    fn http_body_with_a_content_length() {
        let whole = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 11\r\n\r\nhello world";
        assert_eq!(body_of(whole).unwrap(), b"hello world");
        assert_eq!(body_bytewise(whole).unwrap(), b"hello world");
        // Bytes beyond the length are not the body.
        let extra = b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello world";
        assert_eq!(body_of(extra).unwrap(), b"hello");
        assert_eq!(body_of(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").unwrap(), b"");

        // A body that ends early is an error, however much of it came.
        for short in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello worl"[..],
        ] {
            let e = body_of(short).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
            assert!(e.to_string().contains("cut short"), "{e}");
            assert!(body_bytewise(short).is_err());
        }
    }

    #[test]
    fn http_body_chunked() {
        let whole = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n";
        assert_eq!(body_of(whole).unwrap(), b"hello world");
        assert_eq!(body_bytewise(whole).unwrap(), b"hello world");
        let with_trailer = b"HTTP/1.1 200 OK\r\ntransfer-encoding: Chunked\r\n\r\nB\r\nhello world\r\n0\r\nX-Sum: 1\r\n\r\n";
        assert_eq!(body_of(with_trailer).unwrap(), b"hello world");
        assert_eq!(body_of(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n").unwrap(), b"");
        // Chunked wins over a Content-Length, as HTTP/1.1 has it.
        let both = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        assert_eq!(body_of(both).unwrap(), b"hello");

        // Every way of ending before the final `0 CRLF CRLF` is an error:
        // every proper prefix of a whole response's body.
        let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".len();
        for cut in head..whole.len() {
            let e = body_of(&whole[..cut]).expect_err(&format!("cut at {cut}"));
            assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof, "cut at {cut}: {e}");
            assert!(body_bytewise(&whole[..cut]).is_err(), "cut at {cut}");
        }

        // Malformed framing.
        for bad in [
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nhello\r\n0\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\r\nhello\r\n0\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+5\r\nhello\r\n0\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX\r\n0\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n11111111111111111\r\nhello\r\n0\r\n\r\n"[..],
        ] {
            let e = body_of(bad).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
        }
        // A chunk size as large as a u64 holds is a size, and then a cut.
        let vast = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nhello";
        assert_eq!(body_of(vast).unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        // A chunk-size line, or trailers, without end.
        let mut long_size = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;".to_vec();
        long_size.extend_from_slice(&vec![b'x'; HTTP_CHUNK_LINE_MAX + 10]);
        assert_eq!(body_of(&long_size).unwrap_err().kind(), io::ErrorKind::InvalidData);
        let mut long_trailers = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n".to_vec();
        for _ in 0..200 {
            long_trailers.extend_from_slice(b"X-Trailer: value\r\n");
        }
        long_trailers.extend_from_slice(b"\r\n");
        assert_eq!(body_of(&long_trailers).unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn http_head_is_bounded_and_strict() {
        let resp = response(b"HTTP/1.1 403 Forbidden\r\nCapability-Refusal: scope\r\nContent-Length: 2\r\n\r\n{}").unwrap();
        assert_eq!(resp.status, 403);
        assert_eq!(resp.refusal.as_deref(), Some("scope"));
        assert!(resp.body.is_delimited());

        // Neither a length nor chunked: the end of such a body proves
        // nothing, and the caller can tell.
        let mut resp = response(b"HTTP/1.1 200 OK\r\n\r\nto the close").unwrap();
        assert!(!resp.body.is_delimited());
        assert_eq!(read_capped(&mut resp.body, 100).unwrap(), b"to the close");

        // Headers of exactly the limit pass; one more byte does not.
        let head = |filler: usize| {
            let mut raw = b"HTTP/1.1 200 OK\r\nX-Fill: ".to_vec();
            raw.extend_from_slice(&vec![b'a'; filler]);
            raw.extend_from_slice(b"\r\nContent-Length: 0\r\n\r\n");
            raw
        };
        let fixed = head(0).len();
        assert!(response(&head(HTTP_HEAD_MAX - fixed)).is_ok());
        assert!(response(&head(HTTP_HEAD_MAX - fixed + 1)).err().unwrap().contains("too long"));
        let mut endless = b"HTTP/1.1 200 OK\r\n".to_vec();
        for _ in 0..10_000 {
            endless.extend_from_slice(b"X-Header: value\r\n");
        }
        assert!(response(&endless).err().unwrap().contains("too long"));

        for bad in [
            &b""[..],
            &b"HTTP/1.1 200 OK\r\nContent-Length: 5"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n"[..],
            &b"garbage\r\n\r\n"[..],
            &b"HTTP/1.1 OK\r\n\r\n"[..],
            &b"HTTP/2 200\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nno colon here\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Length: five\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Length: +5\r\n\r\nhello"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello!"[..],
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\n\r\n"[..],
        ] {
            assert!(response(bad).is_err(), "expected an error for {:?}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn a_refusal_is_followed_by_the_creators_hint_when_one_is_set() {
        let h = history("hint");
        let raw = |what: &str, status: &str, word: &str| {
            let raw = format!("HTTP/1.1 {status}\r\nCapability-Refusal: {word}\r\nContent-Length: 2\r\n\r\n{{}}");
            http_failure_in(Some(&h.dir), what, response(raw.as_bytes()).unwrap())
        };
        let refused = |what: &str| raw(what, "403 Forbidden", "scope");
        let line = "git.push git-receive-pack: HTTP 403: refused by the capability gateway: scope";
        let push = "git.push git-receive-pack";
        // Unset: nothing.
        assert_eq!(refused(push), line);
        // Set for the push, and only for the capability that was refused.
        git_in(&h.dir, &["config", "cap.git.push.hint", "commit and finish: the bot pushes and opens the pull request"]);
        assert_eq!(
            refused(push),
            format!("{line}\ngit-remote-cap: hint: commit and finish: the bot pushes and opens the pull request")
        );
        assert_eq!(refused("git.fetch info/refs"), "git.fetch info/refs: HTTP 403: refused by the capability gateway: scope");
        // `not_granted` also; any other refusal does not.
        assert!(raw(push, "403 Forbidden", "not_granted").contains("\ngit-remote-cap: hint: commit"));
        for (status, word) in [("403 Forbidden", "revoked"), ("429 Too Many Requests", "rate_limit"), ("502 Bad Gateway", "upstream_error"), ("413 Payload Too Large", "too_large"), ("400 Bad Request", "bad_request")] {
            assert!(!raw(push, status, word).contains("hint"), "{word}");
        }
        // Empty, or blank: nothing.
        for empty in ["", "   "] {
            git_in(&h.dir, &["config", "cap.git.push.hint", empty]);
            assert_eq!(refused(push), line, "{empty:?}");
        }
        // What is blanked: a real LF, CR, TAB, ESC, DEL, a C1 control (U+0085, U+009B),
        // bidi overrides and isolates, zero-width characters, the byte order mark.
        let nasty = "a\nb\rc\td\u{1b}[2Je\u{7f}f\u{85}g\u{9b}h\u{202e}i\u{2066}j\u{200b}k\u{200f}l\u{2060}m\u{feff}n";
        git_in(&h.dir, &["config", "cap.git.push.hint", nasty]);
        let shown = refused(push);
        assert_eq!(shown.lines().count(), 2, "{shown:?}");
        let hint = shown.split("hint: ").nth(1).unwrap();
        assert_eq!(hint, "a b c d [2Je f g h i j k l m n", "{shown:?}");
        assert!(shown.chars().all(|c| !c.is_control() || c == '\n'), "{shown:?}");
        // Invalid UTF-8 (written to the file directly) is replaced, not passed through.
        let config = h.dir.join(".git").join("config");
        git_in(&h.dir, &["config", "--unset-all", "cap.git.push.hint"]);
        let mut text = fs::read(&config).unwrap();
        text.extend_from_slice(b"[cap \"git.push\"]\n\thint = bad\xff\xfebytes\n");
        fs::write(&config, text).unwrap();
        assert!(refused(push).ends_with("hint: bad\u{fffd}\u{fffd}bytes"), "{}", refused(push));
        git_in(&h.dir, &["config", "--unset-all", "cap.git.push.hint"]);
        // Over-long: cut to 512 bytes, here where the cut falls inside a two-byte and a
        // three-byte character.
        for (lead, ch) in [("a", '\u{e9}'), ("ab", '\u{20ac}')] {
            let value = format!("{lead}{}", ch.to_string().repeat(400));
            git_in(&h.dir, &["config", "cap.git.push.hint", &value]);
            let shown = refused(push);
            let hint = shown.split("hint: ").nth(1).unwrap();
            assert!(hint.len() <= 512 && hint.len() > 500 && hint.starts_with(lead), "{} bytes", hint.len());
            assert!(!hint.contains('\u{fffd}') && hint.chars().skip(lead.len()).all(|c| c == ch), "{hint:?}");
        }
        // Several values: git's own precedence, the last one (the checkout's own beats global).
        git_in(&h.dir, &["config", "--unset-all", "cap.git.push.hint"]);
        git_in(&h.dir, &["config", "--add", "cap.git.push.hint", "first"]);
        git_in(&h.dir, &["config", "--add", "cap.git.push.hint", "second"]);
        assert!(refused(push).ends_with("hint: second"));
        // Not a refusal by the gateway (no Capability-Refusal): no hint.
        let upstream = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 2\r\n\r\nno";
        assert_eq!(http_failure_in(Some(&h.dir), push, response(upstream).unwrap()), "git.push git-receive-pack: HTTP 502: no");
        // A repository git cannot read config of: silent.
        assert_eq!(creator_hint(Some(&h.dir.join("absent")), "git.push"), None);
        let _ = fs::remove_dir_all(&h.dir);
    }

    #[test]
    fn text_from_the_other_side_has_no_invisible_or_reordering_characters() {
        assert_eq!(printable("a\u{202e}b\u{200b}c\u{2066}d\u{feff}e\u{85}f", 100), "a b c d e f");
        assert_eq!(printable("caf\u{e9} \u{4e2d}", 100), "caf\u{e9} \u{4e2d}");
    }

    #[test]
    fn a_failed_check_of_history_is_no_reason_to_force() {
        let h = history("cannot-check");
        let tree = git_in(&h.dir, &["rev-parse", "HEAD^{tree}"]);
        // A tree on either end: git's own `needs force`.
        assert_eq!(unforced_refusal(Some(&h.dir), "refs/heads/x", &h.child, &tree), Some("needs force"));
        assert_eq!(unforced_refusal(Some(&h.dir), "refs/heads/x", &tree, &h.child), Some("needs force"));
        // An annotated tag of a commit is a commit for this purpose, as it is for Git.
        git_in(&h.dir, &["tag", "-a", "-m", "t", "rel", &h.child]);
        let tag = git_in(&h.dir, &["rev-parse", "rel"]);
        assert_eq!(unforced_refusal(Some(&h.dir), "refs/heads/x", &h.base, &tag), None);
        // A tag of a tree is "not a commit"; a tag whose target is unreadable is a failed check.
        git_in(&h.dir, &["tag", "-a", "-m", "tt", "treetag", &tree]);
        let treetag = git_in(&h.dir, &["rev-parse", "treetag"]);
        assert_eq!(unforced_refusal(Some(&h.dir), "refs/heads/x", &h.base, &treetag), Some("needs force"));
        git_in(&h.dir, &["tag", "-a", "-m", "tb", "basetag", &h.base]);
        let basetag = git_in(&h.dir, &["rev-parse", "basetag"]);
        let base_obj = h.dir.join(".git/objects").join(&h.base[..2]).join(&h.base[2..]);
        let kept = fs::read(&base_obj).unwrap();
        fs::remove_file(&base_obj).unwrap();
        assert_eq!(unforced_refusal(Some(&h.dir), "refs/heads/x", &basetag, &h.child), Some(CANNOT_CHECK));
        fs::write(&base_obj, kept).unwrap();
        // Git cannot run in the place named: neither "force" nor a pass.
        let absent = h.dir.join("absent");
        assert_eq!(unforced_refusal(Some(&absent), "refs/heads/x", &h.base, &h.child), Some("fetch first"));
        // An object that is there but whose commit cannot be read: a plain error, not "force".
        let obj = h.dir.join(".git/objects").join(&h.child[..2]).join(&h.child[2..]);
        fs::remove_file(&obj).ok();
        let why = unforced_refusal(Some(&h.dir), "refs/heads/x", &h.base, &h.child);
        assert_ne!(why, Some("needs force"));
        assert_ne!(why, None);
        assert!(!["fetch first", "non-fast-forward", "already exists", "needs force", "stale info"].contains(&CANNOT_CHECK));
        let _ = fs::remove_dir_all(&h.dir);
    }

    #[test]
    fn a_non_200_answer_keeps_the_reasons_the_helper_gave_itself() {
        let h = history("keep-reasons");
        let dir = temp_dir("keep-reasons-sock");
        let sock = dir.join("cap.sock");
        let body = r#"{"error": "scope", "message": "no"}"#;
        let resp = format!("HTTP/1.1 403 Forbidden\r\nCapability-Refusal: scope\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        let srv = serve(UnixListener::bind(&sock).unwrap(), vec![resp.into_bytes()]);
        let specs = vec![format!("{}:refs/heads/bot/good", h.child), format!("{}:refs/heads/bot/bad", h.other)];
        let remote_refs = refs(&[("refs/heads/bot/good", &h.base), ("refs/heads/bot/bad", &h.child)]);
        let results = push_batch(&sock, &remote("a", "b"), &specs, &remote_refs, Some(&h.dir), true).unwrap();
        srv.join().unwrap();
        let by: BTreeMap<_, _> = results.into_iter().map(|r| (r.dst, r.outcome)).collect();
        assert_eq!(by["refs/heads/bot/good"], Err("HTTP 403 scope".to_string()));
        assert_eq!(by["refs/heads/bot/bad"], Err("non-fast-forward".to_string()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&h.dir);
    }

    #[test]
    fn the_session_answers_a_push_with_the_helpers_own_error_line() {
        // The helper, not git, is what says `error <dst> fetch first` here: git sends the push
        // line, and the answer is on the helper's standard output.
        let dir = temp_dir("session-push");
        let sock = dir.join("cap.sock");
        let mut advert = pkts(&[b"# service=git-receive-pack\n", b""]);
        advert.extend(pkts(&[format!("{A} refs/heads/x\0report-status\n").as_bytes(), b""]));
        let resp = {
            let mut r = format!("HTTP/1.1 200 OK\r\nContent-Type: application/x-git-receive-pack-advertisement\r\nContent-Length: {}\r\n\r\n", advert.len()).into_bytes();
            r.extend(advert);
            r
        };
        let srv = serve(UnixListener::bind(&sock).unwrap(), vec![resp]);
        let h = history("session-push-repo");
        let input = format!("list for-push\npush {B}:refs/heads/x\n\n");
        let mut output = Vec::new();
        handle_session_in(Some(&h.dir), &sock, &remote("a", "b"), &mut Cursor::new(input), &mut output).unwrap();
        let heads = srv.join().unwrap();
        assert_eq!(heads.len(), 1, "only the advertisement was asked for: no receive-pack POST");
        let text = String::from_utf8(output).unwrap();
        assert!(text.ends_with("error refs/heads/x fetch first\n\n"), "{text:?}");
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&h.dir);
    }

    #[test]
    fn a_refused_call_tells_each_ref_its_status_and_the_gateways_closed_word() {
        assert_eq!(refused_status(403, Some("scope")), "HTTP 403 scope");
        assert_eq!(refused_status(429, Some("quota")), "HTTP 429 quota");
        assert_eq!(refused_status(502, None), "HTTP 502");
        // Anything that is not a plain closed word is left out; nothing else is ever added.
        for odd in ["", "Scope", "a b", "x\ny", "\u{1b}[2J", &"q".repeat(33), "needs force", "non-fast-forward"] {
            assert_eq!(refused_status(403, Some(odd)), "HTTP 403", "{odd:?}");
        }
        // No such text is a word git maps (it compares them whole), whatever the gateway says.
        for word in ["scope", "quota", "revoked", "not_granted", "bad_request", "needs_force", "fetch_first"] {
            let text = refused_status(403, Some(word));
            assert!(text.starts_with("HTTP "));
            assert!(!["fetch first", "non-fast-forward", "already exists", "needs force", "stale info", "no match", "up to date"].contains(&text.as_str()));
        }
    }

    #[test]
    fn a_server_that_advertises_no_thin_gets_no_thin_pack() {
        let advert = |caps: &str| pkts(&[b"# service=git-receive-pack\n", b"", format!("{A} refs/heads/x\0{caps}\n").as_bytes(), b""]);
        assert_eq!(receive_pack_caps(&advert("report-status delete-refs no-thin agent=x")), ["report-status", "delete-refs", "no-thin", "agent=x"]);
        assert!(receive_pack_caps(&advert("report-status")).iter().all(|c| c != "no-thin"));
        assert!(receive_pack_caps(b"garbage").is_empty());
        // The pack: a one-line change to a long file is a delta against the old blob. Thin, that
        // delta is against an object the pack lacks; not thin, the pack stands alone.
        let (dir, old, new) = thin_repo();
        let pack = |thin: bool| build_pack(Some(&dir), thin, std::slice::from_ref(&new), [old.clone()].iter()).unwrap();
        assert!(!pack_stands_alone(&pack(true)), "the pack was meant to be thin");
        assert!(pack_stands_alone(&pack(false)), "a pack for a server that said no-thin must stand alone");
        let _ = fs::remove_dir_all(&dir);
    }

    fn thin_repo() -> (PathBuf, String, String) {
        let dir = temp_dir("thin");
        git_in(&dir, &["init", "-q"]);
        let body: String = (1..=400).map(|i| format!("line {i}\n")).collect();
        fs::write(dir.join("big.txt"), &body).unwrap();
        git_in(&dir, &["add", "-A"]);
        git_in(&dir, &["commit", "-q", "-m", "one"]);
        let old = git_in(&dir, &["rev-parse", "HEAD"]);
        fs::write(dir.join("big.txt"), body.replace("line 200\n", "line 200 changed\n")).unwrap();
        git_in(&dir, &["commit", "-q", "-am", "two"]);
        let new = git_in(&dir, &["rev-parse", "HEAD"]);
        (dir, old, new)
    }

    /// Whether `git index-pack` takes this pack into an empty repository: false for a thin one.
    fn pack_stands_alone(pack: &[u8]) -> bool {
        let empty = temp_dir("thin-empty");
        git_in(&empty, &["init", "-q"]);
        let mut child = Command::new("git")
            .arg("-C")
            .arg(&empty)
            .args(["index-pack", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(pack).unwrap();
        let ok = child.wait().unwrap().success();
        let _ = fs::remove_dir_all(&empty);
        ok
    }

    /// One whole session against a stub receive-pack: the advertisement says `caps`; returns the
    /// pack the helper POSTed.
    fn session_push_pack(caps: &str) -> Vec<u8> {
        let (dir, old, new) = thin_repo();
        let sock_dir = temp_dir("thin-sock");
        let sock = sock_dir.join("cap.sock");
        let mut advert = pkts(&[b"# service=git-receive-pack\n", b""]);
        advert.extend(pkts(&[format!("{old} refs/heads/x\0{caps}\n").as_bytes(), b""]));
        let http = |body: Vec<u8>| {
            let mut r = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
            r.extend(body);
            r
        };
        let report = pkts(&[b"unpack ok\n", b"ok refs/heads/x\n", b""]);
        let listener = UnixListener::bind(&sock).unwrap();
        let srv = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).unwrap();
            s.write_all(&http(advert)).unwrap();
            let (mut s, _) = listener.accept().unwrap();
            let mut got = Vec::new();
            let mut buf = [0u8; 65536];
            let (mut head_end, mut want) = (None, 0usize);
            loop {
                let n = s.read(&mut buf).unwrap();
                got.extend_from_slice(&buf[..n]);
                if head_end.is_none() {
                    if let Some(at) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&got[..at]).to_lowercase();
                        want = head.split("content-length: ").nth(1).and_then(|r| r.split("\r\n").next()).and_then(|v| v.trim().parse().ok()).unwrap();
                        head_end = Some(at + 4);
                    }
                }
                if let Some(h) = head_end {
                    if got.len() >= h + want {
                        got.drain(..h);
                        break;
                    }
                }
            }
            s.write_all(&http(report)).unwrap();
            got
        });
        let input = format!("list for-push\npush {new}:refs/heads/x\n\n");
        let mut output = Vec::new();
        handle_session_in(Some(&dir), &sock, &remote("a", "b"), &mut Cursor::new(input), &mut output).unwrap();
        let body = srv.join().unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(text.contains("ok refs/heads/x\n"), "{text:?}");
        let at = body.windows(4).position(|w| w == b"PACK").expect("a pack in the push");
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&sock_dir);
        body[at..].to_vec()
    }

    #[test]
    fn a_session_against_a_no_thin_server_sends_a_pack_that_stands_alone() {
        assert!(!pack_stands_alone(&session_push_pack("report-status delete-refs")), "without no-thin the pack is thin");
        assert!(pack_stands_alone(&session_push_pack("report-status delete-refs no-thin")), "with no-thin it must stand alone");
    }

    #[test]
    fn leases_and_atomic_pushes_fail_the_push_itself() {
        let mut session = Session::default();
        assert_eq!(session.option("atomic false"), "unsupported");
        assert_eq!(session.push_unsupported, None);
        assert_eq!(session.option("cas refs/heads/x:aaaa"), "unsupported");
        assert_eq!(session.push_unsupported, Some("--force-with-lease is not supported"));
        let mut session = Session::default();
        assert_eq!(session.option("atomic true"), "unsupported");
        // Whatever git does with `unsupported`, a push after either goes nowhere.
        let dir = temp_dir("lease");
        let sock = dir.join("absent.sock");
        let mut output = Vec::new();
        let input = format!("option atomic true\npush +{A}:refs/heads/x\npush {A}:refs/heads/y\n\n");
        handle_session(&sock, &remote("a", "b"), &mut Cursor::new(input), &mut output).unwrap();
        assert_eq!(
            String::from_utf8(output).unwrap(),
            "unsupported\nerror refs/heads/x --atomic is not supported\nerror refs/heads/y --atomic is not supported\n\n"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn refusals_and_errors_are_shown_with_their_reason() {
        let json = r#"{"error": "scope", "message": "repository \"octo/repo\" is not granted"}"#;
        let refused = format!(
            "HTTP/1.1 403 Forbidden\r\nCapability-Refusal: scope\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{json}",
            json.len()
        );
        assert_eq!(
            http_failure("git.fetch info/refs", response(refused.as_bytes()).unwrap()),
            "git.fetch info/refs: HTTP 403: refused by the capability gateway: scope: repository \"octo/repo\" is not granted"
        );
        // A refusal whose body is not what was promised still shows its word.
        let bare = b"HTTP/1.1 429 Too Many Requests\r\ncapability-refusal: concurrency\r\nContent-Length: 4\r\n\r\nnope";
        assert_eq!(
            http_failure("x", response(bare).unwrap()),
            "x: HTTP 429: refused by the capability gateway: concurrency"
        );
        // Not the gateway's refusal: the status, and what the body says,
        // with nothing in it that could drive a terminal.
        let upstream = b"HTTP/1.1 404 Not Found\r\nContent-Length: 28\r\n\r\nRepository\x1b[2J not found.\r\n\r\n";
        assert_eq!(http_failure("x", response(upstream).unwrap()), "x: HTTP 404: Repository [2J not found.");
        let silent = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(http_failure("x", response(silent).unwrap()), "x: HTTP 502");
        // A body cut short does not hide the status.
        let cut = b"HTTP/1.1 500 Oops\r\nCapability-Refusal: internal\r\nContent-Length: 500\r\n\r\n{\"error\"";
        assert_eq!(
            http_failure("x", response(cut).unwrap()),
            "x: HTTP 500: refused by the capability gateway: internal"
        );
    }

    #[test]
    fn the_new_words_get_their_one_line_hint() {
        let refused = |word: &str, status: u16, message: &str| {
            let json = format!("{{\"error\":\"{word}\",\"message\":\"{message}\"}}");
            format!(
                "HTTP/1.1 {status} \r\nCapability-Refusal: {word}\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\n\r\n{json}",
                json.len()
            )
        };
        // The front's own word: its sentence says whether the call was sent on, in either of
        // its two forms, and the helper adds no hint of its own to either.
        assert_eq!(
            http_failure("x", response(refused("gateway_unavailable", 502, "the gateway could not be reached, so the call was not sent on to the tool; it may be tried again shortly").as_bytes()).unwrap()),
            "x: HTTP 502: refused by the capability gateway: gateway_unavailable: the gateway could not be reached, so the call was not sent on to the tool; it may be tried again shortly"
        );
        assert_eq!(
            http_failure("x", response(refused("gateway_unavailable", 502, "the connection to the gateway ended before a whole answer, so the call may or may not have reached the tool").as_bytes()).unwrap()),
            "x: HTTP 502: refused by the capability gateway: gateway_unavailable: the connection to the gateway ended before a whole answer, so the call may or may not have reached the tool"
        );
        assert_eq!(word_hint("gateway_unavailable"), None);
        // The key could not be used: the hint names its holder's mend, and the renew command.
        assert_eq!(
            http_failure("x", response(refused("key_failed", 502, "the key behind this capability could not be used; whoever holds the key must fix it, and retrying will not help").as_bytes()).unwrap()),
            "x: HTTP 502: refused by the capability gateway: key_failed: the key behind this capability could not be used; whoever holds the key must fix it, and retrying will not help\
             \ngit-remote-cap: hint: the key behind this capability could not be used; its holder must renew it (for a capability of your own: hostside renew BOX)"
        );
        // A word with no hint of the helper's own, and no creator's: one line, as before.
        assert_eq!(
            http_failure("x", response(refused("upstream_error", 502, "the tool behind this capability failed").as_bytes()).unwrap()),
            "x: HTTP 502: refused by the capability gateway: upstream_error: the tool behind this capability failed"
        );
        // The creator's hint is not displaced by the helper's: `scope` never has one of
        // the helper's, so the two never compete.
        assert_eq!(word_hint("scope"), None);
        assert_eq!(word_hint("not_granted"), None);
    }

    #[test]
    fn json_string_field_reads_the_gateways_bodies() {
        let body = r#" { "error" : "scope", "n": 1.5e3, "nested": {"message": "inner", "a": [1, "]", {"b": null}]},
            "flag": true, "message": "a \"quoted\" \\ \/ line\nwith é and \ud83d", "after": "x" } "#;
        assert_eq!(json_string_field(body, "error").as_deref(), Some("scope"));
        assert_eq!(
            json_string_field(body, "message").as_deref(),
            Some("a \"quoted\" \\ / line\nwith \u{e9} and \u{fffd}")
        );
        assert_eq!(json_string_field(body, "after").as_deref(), Some("x"));
        assert_eq!(json_string_field(body, "missing"), None);
        assert_eq!(json_string_field(body, "n"), None);
        for bad in ["", "{}", "[]", "{\"message\"", "{\"message\": \"unterminated", "not json", "{\"message\": 5}"] {
            assert_eq!(json_string_field(bad, "message"), None, "{bad:?}");
        }
        assert_eq!(printable("a\x1b[0m\tb\r\n", 100), "a [0m b  ");
        assert_eq!(printable("abcdef", 3), "abc...");
    }

    #[test]
    fn capabilities_and_options() {
        let dir = temp_dir("options");
        let sock = dir.join("absent.sock"); // nothing here talks to the gateway
        let input = "capabilities\n\
            option depth 1\n\
            option depth 2147483647\n\
            option depth 0\n\
            option depth -1\n\
            option depth 2147483648\n\
            option depth +3\n\
            option depth\n\
            option depth one\n\
            option progress true\n\
            option verbosity 1\n\
            option followtags true\n\
            option cloning true\n\
            option check-connectivity true\n\
            option update-shallow true\n\
            option deepen-relative true\n\
            option deepen-since 1700000000\n\
            option deepen-not refs/heads/main\n\
            option dry-run true\n\
            option force true\n\
            option atomic true\n\
            option pushcert true\n\
            option push-option ci.skip\n\
            option object-format true\n\
            option from-promisor true\n\
            option filter blob:none\n\
            option no-such-option x\n\
            option\n";
        let mut output = Vec::new();
        let err = handle_session(&sock, &remote("a", "b"), &mut Cursor::new(input), &mut output).unwrap_err();
        // The bare `option` is no command at all; everything before it was answered.
        assert!(err.contains("unsupported remote-helper command"), "{err}");
        let text = String::from_utf8(output).unwrap();
        let mut lines = text.lines();
        assert_eq!(lines.by_ref().take(4).collect::<Vec<_>>(), ["fetch", "option", "push", ""]);
        let replies: Vec<&str> = lines.collect();
        assert_eq!(&replies[..3], ["ok", "ok", "ok"]);
        for reply in &replies[3..8] {
            assert!(reply.starts_with("error invalid depth"), "{reply}");
        }
        assert_eq!(replies.len(), 8 + 18);
        for reply in &replies[8..] {
            assert_eq!(*reply, "unsupported");
        }

        let mut session = Session::default();
        assert_eq!(session.fetch_blocker(), None);
        assert_eq!(session.option("depth 3"), "ok");
        assert_eq!(session.depth, Some(3));
        assert_eq!(session.option("depth nonsense"), "error invalid depth \"nonsense\"");
        assert!(session.fetch_blocker().unwrap().contains("not a depth"), "a refused depth is not a fetch without one");
        assert_eq!(session.option("depth 0"), "ok");
        assert_eq!(session.depth, None, "depth 0 is no depth: how git takes one back");
        assert_eq!(session.fetch_blocker(), None);

        // Answered `unsupported`, and remembered: git fetches regardless of
        // that answer, so the fetch itself must not pass them by.
        assert_eq!(session.option("deepen-relative true"), "unsupported");
        assert!(session.fetch_blocker().unwrap().contains("--deepen"));
        assert_eq!(session.option("deepen-relative false"), "unsupported");
        assert_eq!(session.fetch_blocker(), None, "git takes deepen-relative back too");
        for (option, flag) in [
            ("deepen-since 1700000000", "--shallow-since"),
            ("deepen-not refs/heads/main", "--shallow-exclude"),
        ] {
            let mut session = Session::default();
            assert_eq!(session.option(option), "unsupported");
            assert!(session.fetch_blocker().unwrap().contains(flag), "{option}");
        }
        // A filter is not a reason to fail (git itself fetches everything
        // from a server without filters), but it is said.
        let mut session = Session::default();
        assert_eq!(session.option("filter blob:none"), "unsupported");
        assert!(session.filter);
        assert_eq!(session.fetch_blocker(), None);
        // What only advises changes nothing.
        for option in ["progress true", "verbosity 2", "followtags true", "cloning true", "update-shallow true"] {
            let mut session = Session::default();
            assert_eq!(session.option(option), "unsupported");
            assert_eq!(session.fetch_blocker(), None, "{option}");
            assert!(!session.filter && session.depth.is_none());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_option_that_is_not_honoured_fails_the_fetch_instead_of_passing() {
        let dir = temp_dir("deepen");
        let sock = dir.join("absent.sock");
        let input = format!("option depth 1\noption deepen-relative true\nfetch {A} refs/heads/main\n\n");
        let mut output = Vec::new();
        let err = handle_session(&sock, &remote("a", "b"), &mut Cursor::new(input), &mut output).unwrap_err();
        assert!(err.contains("--deepen is not supported"), "{err}");
        assert_eq!(String::from_utf8(output).unwrap(), "ok\nunsupported\n", "no blank line: the batch did not succeed");

        for (option, reply, why) in [
            ("deepen-since 1700000000", "unsupported\n", "--shallow-since is not supported"),
            ("deepen-not refs/heads/main", "unsupported\n", "--shallow-exclude is not supported"),
            ("depth many", "error invalid depth \"many\"\n", "not a depth"),
        ] {
            let input = format!("option {option}\nfetch {A} refs/heads/main\n\n");
            let mut output = Vec::new();
            let err = handle_session(&sock, &remote("a", "b"), &mut Cursor::new(input), &mut output).unwrap_err();
            assert!(err.contains(why), "{option}: {err}");
            assert_eq!(String::from_utf8(output).unwrap(), reply, "{option}");
        }

        let mut output = Vec::new();
        let err = handle_session(&sock, &remote("a", "b"), &mut Cursor::new("fetch nonsense refs/heads/main\n\n"), &mut output)
            .unwrap_err();
        assert!(err.contains("malformed fetch command"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    // --- push: an unforced update is a fast-forward, as it is for Git ---

    fn git_in(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.org", "-c", "commit.gpgsign=false"])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    }

    /// A repository with `base`, `child` (a fast-forward of base) and `other`
    /// (diverged from `child`), and a `stranger`: an id it does not hold.
    struct History {
        dir: PathBuf,
        base: String,
        child: String,
        other: String,
    }
    const STRANGER: &str = "dddddddddddddddddddddddddddddddddddddddd";

    fn history(tag: &str) -> History {
        let dir = temp_dir(tag);
        git_in(&dir, &["init", "-q"]);
        git_in(&dir, &["commit", "-q", "--allow-empty", "-m", "base"]);
        let base = git_in(&dir, &["rev-parse", "HEAD"]);
        git_in(&dir, &["commit", "-q", "--allow-empty", "-m", "child"]);
        let child = git_in(&dir, &["rev-parse", "HEAD"]);
        git_in(&dir, &["checkout", "-q", "-b", "side", &base]);
        git_in(&dir, &["commit", "-q", "--allow-empty", "-m", "other"]);
        let other = git_in(&dir, &["rev-parse", "HEAD"]);
        History { dir, base, child, other }
    }

    fn refs(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    type Planned = (Vec<(String, String, String)>, BTreeMap<String, String>);

    fn plan(h: &History, specs: &[&str], remote: &[(&str, &str)]) -> Planned {
        let specs: Vec<String> = specs.iter().map(|s| s.to_string()).collect();
        let (updates, errors) = plan_push(&specs, &refs(remote), Some(&h.dir)).unwrap();
        (updates.into_iter().map(|u| (u.old_oid, u.new_oid, u.dst)).collect(), errors)
    }

    #[test]
    fn an_unforced_fast_forward_is_sent() {
        let h = history("ff");
        let (sent, errors) = plan(&h, &[&format!("{}:refs/heads/bot/x", h.child)], &[("refs/heads/bot/x", &h.base)]);
        assert_eq!(sent, [(h.base.clone(), h.child.clone(), "refs/heads/bot/x".to_string())]);
        assert!(errors.is_empty(), "{errors:?}");
        // The same object where it already is needs no history either.
        let (sent, errors) = plan(&h, &[&format!("{}:refs/heads/bot/x", h.base)], &[("refs/heads/bot/x", &h.base)]);
        assert_eq!((sent.len(), errors.len()), (1, 0));
        let _ = fs::remove_dir_all(&h.dir);
    }

    #[test]
    fn an_old_object_this_repository_lacks_is_fetch_first() {
        let h = history("fetch-first");
        let (sent, errors) = plan(&h, &[&format!("{}:refs/heads/bot/x", h.child)], &[("refs/heads/bot/x", STRANGER)]);
        assert!(sent.is_empty());
        assert_eq!(errors, refs(&[("refs/heads/bot/x", "fetch first")]));
        let _ = fs::remove_dir_all(&h.dir);
    }

    #[test]
    fn a_diverged_update_is_non_fast_forward_and_a_rewind_is_too() {
        let h = history("diverged");
        for (new, old) in [(&h.other, &h.child), (&h.base, &h.child)] {
            let (sent, errors) = plan(&h, &[&format!("{new}:refs/heads/bot/x")], &[("refs/heads/bot/x", old)]);
            assert!(sent.is_empty());
            assert_eq!(errors, refs(&[("refs/heads/bot/x", "non-fast-forward")]));
        }
        // A tree is no commit: Git says the update needs force.
        let tree = git_in(&h.dir, &["rev-parse", "HEAD^{tree}"]);
        let (_, errors) = plan(&h, &[&format!("{tree}:refs/heads/bot/x")], &[("refs/heads/bot/x", &h.child)]);
        assert_eq!(errors, refs(&[("refs/heads/bot/x", "needs force")]));
        let _ = fs::remove_dir_all(&h.dir);
    }

    #[test]
    fn a_plus_sends_what_would_be_refused() {
        let h = history("forced");
        let remote = [("refs/heads/bot/x", h.child.as_str())];
        let (sent, errors) = plan(&h, &[&format!("+{}:refs/heads/bot/x", h.other)], &remote);
        assert_eq!(sent, [(h.child.clone(), h.other.clone(), "refs/heads/bot/x".to_string())]);
        assert!(errors.is_empty(), "{errors:?}");
        // Even an old object this repository lacks, and an existing tag.
        let (sent, _) = plan(&h, &[&format!("+{}:refs/heads/bot/x", h.child)], &[("refs/heads/bot/x", STRANGER)]);
        assert_eq!(sent.len(), 1);
        let (sent, _) = plan(&h, &[&format!("+{}:refs/tags/v1", h.child)], &[("refs/tags/v1", &h.base)]);
        assert_eq!(sent.len(), 1);
        let _ = fs::remove_dir_all(&h.dir);
    }

    #[test]
    fn a_new_ref_and_a_delete_need_no_history_and_an_existing_tag_is_not_moved() {
        let h = history("new-delete");
        // A new ref, a new tag.
        let (sent, errors) = plan(
            &h,
            &[&format!("{}:refs/heads/bot/new", h.other), &format!("{}:refs/tags/v2", h.other)],
            &[("refs/heads/bot/x", &h.child)],
        );
        assert_eq!((sent.len(), errors.len()), (2, 0));
        assert!(sent.iter().all(|(old, _, _)| old == ZERO_OID_SHA1));
        // A delete, even of a ref whose object this repository lacks.
        let (sent, errors) = plan(&h, &[":refs/heads/bot/x"], &[("refs/heads/bot/x", STRANGER)]);
        assert_eq!(sent, [(STRANGER.to_string(), ZERO_OID_SHA1.to_string(), "refs/heads/bot/x".to_string())]);
        assert!(errors.is_empty(), "{errors:?}");
        // An existing tag at another object, even a descendant, is Git's `already exists`.
        let (sent, errors) = plan(&h, &[&format!("{}:refs/tags/v1", h.child)], &[("refs/tags/v1", &h.base)]);
        assert!(sent.is_empty());
        assert_eq!(errors, refs(&[("refs/tags/v1", "already exists")]));
        let _ = fs::remove_dir_all(&h.dir);
    }

    #[test]
    fn a_mixed_push_sends_the_good_ref_alone() {
        let h = history("mixed");
        let specs = [format!("{}:refs/heads/bot/good", h.child), format!("{}:refs/heads/bot/bad", h.other)];
        let specs: Vec<&str> = specs.iter().map(String::as_str).collect();
        let remote = [("refs/heads/bot/good", h.base.as_str()), ("refs/heads/bot/bad", h.child.as_str())];
        let (sent, errors) = plan(&h, &specs, &remote);
        assert_eq!(sent, [(h.base.clone(), h.child.clone(), "refs/heads/bot/good".to_string())]);
        assert_eq!(errors, refs(&[("refs/heads/bot/bad", "non-fast-forward")]));
        let _ = fs::remove_dir_all(&h.dir);
    }

    #[test]
    fn a_refused_ref_is_reported_to_git_and_never_sent_to_the_gateway() {
        let h = history("refused-push-repo");
        let (head, parent) = (h.child.clone(), h.base.clone());
        let dir = temp_dir("refused-push");
        let sock = dir.join("absent.sock"); // nothing listens: a request would fail
        let specs = vec![format!("{parent}:refs/heads/bot/x")]; // a rewind: no fast-forward
        let remote_refs = refs(&[("refs/heads/bot/x", &head)]);
        let results = push_batch(&sock, &remote("a", "b"), &specs, &remote_refs, Some(&h.dir), true).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].dst, "refs/heads/bot/x");
        assert_eq!(results[0].outcome, Err("non-fast-forward".to_string()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&h.dir);
    }

    /// Serves one canned response a connection, and hands back each request's head.
    fn serve(listener: UnixListener, responses: Vec<Vec<u8>>) -> std::thread::JoinHandle<Vec<String>> {
        std::thread::spawn(move || {
            let mut heads = Vec::new();
            for resp in responses {
                let (mut s, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap();
                heads.push(String::from_utf8_lossy(&buf[..n]).into_owned());
                s.write_all(&resp).unwrap();
            }
            heads
        })
    }

    #[test]
    fn early_close_with_an_answer_is_the_answer_not_a_write_error() {
        let dir = temp_dir("413");
        let sock = dir.join("cap.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let srv = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 256];
            let _ = s.read(&mut buf);
            let resp = b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 8\r\nConnection: close\r\n\r\ntoo big!";
            let _ = s.write_all(resp);
            let _ = s.shutdown(std::net::Shutdown::Both);
        });

        let big = vec![b'x'; 2 * 1024 * 1024];
        let mut resp = http_open(&sock, "POST", "/call/git.push/a/b/git-receive-pack", &[], Some(&big)).unwrap();
        srv.join().unwrap();
        assert_eq!(resp.status, 413);
        assert_eq!(read_capped(&mut resp.body, HTTP_BODY_MAX).unwrap(), b"too big!");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn list_for_push_over_mock_unix_http_server() {
        let dir = temp_dir("push-list");
        let sock = dir.join("cap.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let mut pkt = Vec::new();
        write_pkt_line(&mut pkt, b"# service=git-receive-pack\n");
        pkt.extend_from_slice(b"0000");
        write_pkt_line(
            &mut pkt,
            b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa refs/heads/main\0report-status\n",
        );
        pkt.extend_from_slice(b"0000");
        let mut resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-git-receive-pack-advertisement\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            pkt.len()
        )
        .into_bytes();
        resp.extend_from_slice(&pkt);
        let srv = serve(listener, vec![resp]);

        let mut input = Cursor::new(b"capabilities\nlist for-push\n".to_vec());
        let mut output = Vec::new();
        let remote = parse_github_url("github/acme/widget.git").unwrap();
        handle_session(&sock, &remote, &mut input, &mut output).unwrap();
        let heads = srv.join().unwrap();
        assert!(
            heads[0].starts_with("GET /call/git.push/acme/widget/info/refs?service=git-receive-pack HTTP/1.1\r\n"),
            "unexpected request:\n{}",
            heads[0]
        );

        let text = String::from_utf8(output).unwrap();
        assert_eq!(
            text,
            "fetch\noption\npush\n\naaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa refs/heads/main\n\n"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn list_goes_to_git_fetch_and_only_there() {
        let dir = temp_dir("fetch-list");
        let sock = dir.join("cap.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let advert = pkts(&[
            b"# service=git-upload-pack\n",
            b"",
            format!("{A} HEAD\0side-band-64k symref=HEAD:refs/heads/trunk\n").as_bytes(),
            format!("{A} refs/heads/trunk\n").as_bytes(),
            b"",
        ]);
        // Chunked, in two chunks that split a pkt-line.
        let mut resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for part in [&advert[..30], &advert[30..]] {
            resp.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
            resp.extend_from_slice(part);
            resp.extend_from_slice(b"\r\n");
        }
        resp.extend_from_slice(b"0\r\n\r\n");
        let srv = serve(listener, vec![resp]);

        let mut output = Vec::new();
        handle_session(&sock, &remote("acme", "widget"), &mut Cursor::new("list\n"), &mut output).unwrap();
        let heads = srv.join().unwrap();
        assert!(
            heads[0].starts_with("GET /call/git.fetch/acme/widget/info/refs?service=git-upload-pack HTTP/1.1\r\n"),
            "unexpected request:\n{}",
            heads[0]
        );
        let lower = heads[0].to_ascii_lowercase();
        for never in ["git-protocol", "content-encoding", "transfer-encoding"] {
            assert!(!lower.contains(never), "the request must not carry {never}:\n{}", heads[0]);
        }
        assert_eq!(
            String::from_utf8(output).unwrap(),
            format!("@refs/heads/trunk HEAD\n{A} refs/heads/trunk\n\n")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_refused_list_is_an_error_naming_the_refusal_and_never_tries_the_other_grant() {
        for (command, route) in [("list\n", "/call/git.fetch/"), ("list for-push\n", "/call/git.push/")] {
            let dir = temp_dir("refused");
            let sock = dir.join("cap.sock");
            let listener = UnixListener::bind(&sock).unwrap();
            let body = r#"{"error": "scope", "message": "acme/widget is not in this grant"}"#;
            let resp = format!(
                "HTTP/1.1 403 Forbidden\r\nCapability-Refusal: scope\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            // One response is all there is: the server thread then drops the
            // listener, so a second request would fail to connect, not hang.
            let srv = serve(listener, vec![resp.into_bytes()]);
            let mut output = Vec::new();
            let err = handle_session(&sock, &remote("acme", "widget"), &mut Cursor::new(command), &mut output).unwrap_err();
            let heads = srv.join().unwrap();
            assert_eq!(heads.len(), 1);
            assert!(heads[0].contains(route), "{command:?} went to:\n{}", heads[0]);
            assert!(err.contains("HTTP 403"), "{err}");
            assert!(err.contains("scope"), "{err}");
            assert!(err.contains("acme/widget is not in this grant"), "{err}");
            assert!(output.is_empty(), "a refused list lists nothing");
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn a_list_response_cut_short_is_an_error() {
        let advert = pkts(&[
            b"# service=git-upload-pack\n",
            b"",
            format!("{A} HEAD\0side-band-64k\n").as_bytes(),
            b"",
        ]);
        let chunk = |data: &[u8]| {
            let mut out = format!("{:x}\r\n", data.len()).into_bytes();
            out.extend_from_slice(data);
            out.extend_from_slice(b"\r\n");
            out
        };
        let mut no_terminator = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        no_terminator.extend_from_slice(&chunk(&advert));
        let mut short_length = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", advert.len() + 1).into_bytes();
        short_length.extend_from_slice(&advert);
        let mut close_delimited = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        close_delimited.extend_from_slice(&advert);

        for (resp, why) in [(no_terminator, "cut short"), (short_length, "cut short"), (close_delimited, "neither")] {
            let dir = temp_dir("cut-list");
            let sock = dir.join("cap.sock");
            let srv = serve(UnixListener::bind(&sock).unwrap(), vec![resp]);
            let mut output = Vec::new();
            let err = handle_session(&sock, &remote("a", "b"), &mut Cursor::new("list\n"), &mut output).unwrap_err();
            srv.join().unwrap();
            assert!(err.contains(why), "{err}");
            assert!(output.is_empty(), "nothing is listed from a response that did not end properly");
            let _ = fs::remove_dir_all(&dir);
        }
    }

    /// Nothing a server sends reaches Git's remote-helper channel as more than
    /// the one line it is written on (an earlier review found this).
    #[test]
    fn server_text_never_begins_a_line_of_the_helper_protocol() {
        // 1. `list for-push`: a "ref name" with newlines inside one pkt-line is not listed.
        let dir = temp_dir("inject");
        let sock = dir.join("cap.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let mut pkt = Vec::new();
        write_pkt_line(&mut pkt, b"# service=git-receive-pack\n");
        pkt.extend_from_slice(b"0000");
        write_pkt_line(&mut pkt, format!("{A} refs/heads/x\n{B} refs/heads/forged\n\nok refs/heads/main\0report-status\n").as_bytes());
        write_pkt_line(&mut pkt, format!("{B} refs/heads/real\n").as_bytes());
        pkt.extend_from_slice(b"0000");
        let mut resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", pkt.len()).into_bytes();
        resp.extend_from_slice(&pkt);
        let srv = serve(listener, vec![resp]);
        let mut output = Vec::new();
        handle_session(&sock, &remote("a", "b"), &mut Cursor::new("list for-push\n"), &mut output).unwrap();
        srv.join().unwrap();
        let text = String::from_utf8(output).unwrap();
        assert_eq!(text, format!("{B} refs/heads/real\n\n"));
        let _ = fs::remove_dir_all(&dir);

        // 2. The push report: an `ng` reason and an unpack status are one line each.
        let mut pkt = Vec::new();
        write_pkt_line(&mut pkt, b"unpack ok\n");
        write_pkt_line(&mut pkt, b"ng refs/heads/a nope\nok refs/heads/b\n");
        pkt.extend_from_slice(b"0000");
        let report = parse_receive_pack_report(&pkt).unwrap();
        assert_eq!(report.refs.get("refs/heads/a"), Some(&Err("nope ok refs/heads/b".to_string())));
        let mut pkt = Vec::new();
        write_pkt_line(&mut pkt, b"unpack bad\nok refs/heads/a\n");
        pkt.extend_from_slice(b"0000");
        let report = parse_receive_pack_report(&pkt).unwrap();
        assert_eq!(report.unpack_err.as_deref(), Some("unpack bad ok refs/heads/a"));
    }

    #[test]
    fn receive_pack_report_parses_ok_and_ng() {
        let mut pkt = Vec::new();
        write_pkt_line(&mut pkt, b"unpack ok\n");
        write_pkt_line(&mut pkt, b"ok refs/heads/main\n");
        write_pkt_line(&mut pkt, b"ng refs/heads/protected pre-receive hook declined\n");
        pkt.extend_from_slice(b"0000");
        let report = parse_receive_pack_report(&pkt).unwrap();
        assert_eq!(report.unpack_err, None);
        assert_eq!(report.refs.get("refs/heads/main"), Some(&Ok(())));
        assert_eq!(
            report.refs.get("refs/heads/protected"),
            Some(&Err("pre-receive hook declined".to_string()))
        );
    }
}
