//! A broker on another host, named `ssh://[user@]host[:port]`: each connection is one
//! `ssh HOST hostside dial-stdio`, whose stdin and stdout carry the connection. The far
//! `hostside` joins them to that user's own socket, found as any `hostside` there finds it.
//!
//! After the far side's first line the bytes go in frames, both ways: a length (4 bytes, big-endian, at
//! most [`FRAME_MAX`]) and that many bytes; a length of 0 ends that way, and the other goes on.
//! ssh's own ends of file would not do: the process that shares a login keeps its copy of stdout open, so
//! the host's end would not be seen; and a lost link would look like an end.
//!
//! The system's `ssh` does the login, so the user's own config, keys and known hosts apply, and
//! nothing here loosens its checking of the host's key. Connections share one login through
//! ssh's own multiplexing: a master started in the foreground, where it may ask for a
//! passphrase, goes to the background and ends after a minute without use.
//!
//! The far side is believed as the broker is, but what it says before the connection is up, on
//! stdout or stderr, is bounded and escaped before a person sees it.

use crate::display::escape_display;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, BufReader, ReadBuf};
use tokio::net::UnixStream;
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};

/// The command run on the far host. A login shell reads it there: these words mean the same in all of them.
const FAR: &str = "hostside dial-stdio";
/// What the far side says first, once it is joined to its socket (or cannot be): `HELLO ok`, or
/// `HELLO err <why>`, and a newline. The number is this exchange's version.
pub const HELLO: &str = "hostside-dial 1";
/// The most bytes in one frame.
pub const FRAME_MAX: usize = 64 * 1024;
/// The most read while looking for that line.
const HELLO_MAX: usize = 4096;
/// The most of ssh's stderr kept for a failure's message.
const STDERR_MAX: usize = 8192;
/// How long an existing shared login has to bring the first line, before it is taken for dead (a laptop that
/// slept, or changed network: ssh itself takes half a minute to see it).
const SHARED_WAIT: Duration = Duration::from_secs(10);
/// How long a connection on a fresh login has.
const FRESH_WAIT: Duration = Duration::from_secs(30);
/// How long a login may take, a person at its prompts included: a host that takes the connection and then stalls
/// is waited for no longer. An sshd gives a login 120 s unless told otherwise.
const LOGIN_WAIT: Duration = Duration::from_secs(150);
/// How long a call to ssh that stays on this machine has.
const LOCAL_WAIT: Duration = Duration::from_secs(5);
/// How long a connection is tried again for while the host refuses more sessions on one login.
const SESSIONS_WAIT: Duration = Duration::from_secs(20);
/// ssh binds `<path>.<16 characters>` and renames it; 103 bytes is a Mac's limit.
const CONTROL_MAX: usize = 103 - 17;

/// `ssh://[user@]host[:port]`, checked: every part is one ssh takes as what it is, and none can be
/// read as an option, or by a shell that the user's ssh config hands it to (`ProxyCommand`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    user: Option<String>,
    host: String,
    port: Option<u16>,
}

impl Address {
    /// `None`: not an `ssh://` address at all (a path).
    pub fn parse(s: &str) -> Option<Result<Address, String>> {
        let rest = s.strip_prefix("ssh://")?;
        Some(Self::parts(rest).map_err(|why| format!("{}: {why}; the form is ssh://[user@]host[:port]", escape_display(s))))
    }

    fn parts(rest: &str) -> Result<Address, &'static str> {
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        if rest.contains(['/', '?', '#']) {
            return Err("nothing goes after the host (the far hostside finds its own socket)");
        }
        let (user, at) = match rest.rsplit_once('@') {
            Some((u, h)) => (Some(u), h),
            None => (None, rest),
        };
        let word = |s: &str| s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
        if let Some(u) = user {
            if u.contains(':') {
                return Err("a password does not go in the address (ssh asks for one)");
            }
            if u.is_empty() || u.starts_with('-') || !word(u) {
                return Err("the user is letters, digits, '.', '_' and '-', and does not start with '-'");
            }
        }
        let (host, port) = if let Some(v6) = at.strip_prefix('[') {
            let (h, p) = v6.split_once(']').ok_or("an IPv6 address needs its closing ']'")?;
            if h.parse::<std::net::Ipv6Addr>().is_err() {
                return Err("what is in [ ] is not an IPv6 address");
            }
            match p {
                "" => (h, None),
                p => (h, Some(p.strip_prefix(':').ok_or("only :port goes after ']'")?)),
            }
        } else {
            let (h, p) = match at.split_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (at, None),
            };
            if h.is_empty() || h.starts_with('-') || !word(h) {
                return Err("the host is letters, digits, '.', '_' and '-', and does not start with '-'");
            }
            (h, p)
        };
        let port = match port {
            None => None,
            Some(p) => match p.parse::<u16>() {
                Ok(n) if n != 0 && p.bytes().all(|b| b.is_ascii_digit()) => Some(n),
                _ => return Err("the port is a number from 1 to 65535"),
            },
        };
        Ok(Address { user: user.map(String::from), host: host.into(), port })
    }
}

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ssh://")?;
        if let Some(u) = &self.user {
            write!(f, "{u}@")?;
        }
        match self.host.contains(':') {
            true => write!(f, "[{}]", self.host)?,
            false => f.write_str(&self.host)?,
        }
        self.port.map_or(Ok(()), |p| write!(f, ":{p}"))
    }
}

/// How connections to the host share a login.
#[derive(Clone, Debug, PartialEq)]
enum Sharing {
    /// Through a control path of ours (its lock file is beside it).
    Ours(PathBuf),
    /// Through the one the user's own ssh config names. `starts`: it also keeps a master (ControlPersist).
    Users { starts: bool, lock: Option<PathBuf> },
    /// Not: each connection logs in.
    Off,
}

/// What `ssh -G` says of the host, and what follows from it. Read once for the command.
#[derive(Clone, Debug)]
struct Plan {
    sharing: Sharing,
    /// Options of ours where the user's config leaves ssh's defaults.
    extra: Vec<String>,
}

/// A host reached over ssh.
#[derive(Debug)]
pub struct Host {
    addr: Address,
    program: OsString,
    plan: tokio::sync::OnceCell<Plan>,
    /// One look at the shared login at a time, in this process.
    turn: tokio::sync::Mutex<()>,
}

/// Why a connection did not come up.
enum Fail {
    /// For a person.
    Said(String),
    /// Nothing came in time: on a shared login, its link may be gone.
    Silent,
    /// The host has no room for another session on this login, and this connection could not make one of its own.
    NoSession(String),
}

impl Host {
    /// The host's name, as the address has it.
    pub fn name(&self) -> &str {
        &self.addr.host
    }

    pub fn new(addr: Address) -> Host {
        Host { addr, program: "ssh".into(), plan: Default::default(), turn: Default::default() }
    }

    /// A connection to the broker there. Every failure comes before any of the caller's bytes were sent.
    pub async fn connect(&self) -> Result<Conn, String> {
        let plan = self.plan.get_or_try_init(|| self.look()).await?;
        let until = tokio::time::Instant::now() + SESSIONS_WAIT;
        let mut again = true;
        loop {
            let shared = self.login(plan).await?;
            match self.dial(plan, shared).await {
                Ok(c) => return Ok(c),
                Err(Fail::Said(why)) => return Err(why),
                Err(Fail::NoSession(why)) => {
                    if tokio::time::Instant::now() >= until {
                        return Err(why);
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                Err(Fail::Silent) if shared && again => {
                    again = false;
                    eprintln!("hostside: no answer from {} for {} s: logging in again", self.addr.host, SHARED_WAIT.as_secs());
                    // The old master takes no more connections, and ends once ssh sees the link is gone. One of
                    // the user's own is left alone: this connection goes round it.
                    if !matches!(plan.sharing, Sharing::Ours(_)) {
                        return self.dial(&Plan { sharing: Sharing::Off, ..plan.clone() }, false).await.map_err(|f| self.said(f));
                    }
                    let _turn = self.turn.lock().await;
                    let _ = self.control(plan, "stop").await;
                }
                Err(f) => return Err(self.said(f)),
            }
        }
    }

    fn said(&self, f: Fail) -> String {
        match f {
            Fail::Said(w) | Fail::NoSession(w) => w,
            Fail::Silent => format!("no answer from hostside on {} in time: the ssh login, or the hostside there, stalled", self.addr.host),
        }
    }

    fn command(&self, plan: &Plan) -> Command {
        let mut c = Command::new(&self.program);
        // No terminal, no agent or X11 of the user's lent to the host, and none of the forwards or
        // the command the user's config may have for a login of their own.
        c.args(["-T", "-a", "-x", "-o", "ClearAllForwardings=yes", "-o", "RemoteCommand=none"]);
        c.args(&plan.extra);
        match &plan.sharing {
            Sharing::Ours(p) => {
                c.arg("-o").arg(format!("ControlPath={}", control_arg(p).unwrap_or_else(|| "none".into())));
            }
            Sharing::Users { .. } => {}
            Sharing::Off => {
                c.args(["-o", "ControlPath=none"]);
            }
        }
        if let Some(u) = &self.addr.user {
            c.arg("-l").arg(u);
        }
        if let Some(p) = self.addr.port {
            c.arg("-p").arg(p.to_string());
        }
        c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true);
        c
    }

    /// `ssh -G`: the user's config as ssh reads it for this host. Nothing is connected to.
    async fn look(&self) -> Result<Plan, String> {
        let bare = Plan { sharing: Sharing::Users { starts: false, lock: None }, extra: Vec::new() };
        let mut c = self.command(&bare);
        c.arg("-G").arg("--").arg(&self.addr.host).stdout(Stdio::piped()).stderr(Stdio::piped());
        let out = match tokio::time::timeout(LOCAL_WAIT * 2, c.output()).await {
            Ok(Ok(o)) => o,
            Ok(Err(e)) if e.kind() == io::ErrorKind::NotFound => return Err("there is no ssh on your PATH".into()),
            Ok(Err(e)) => return Err(format!("ssh: {e}")),
            Err(_) => return Err("ssh -G did not end: something in your ssh config hangs".into()),
        };
        if !out.status.success() {
            return Err(format!("ssh does not take this host with your ssh config{}", tail(&String::from_utf8_lossy(&out.stderr))));
        }
        Ok(plan(&String::from_utf8_lossy(&out.stdout), control_dir().as_deref(), &self.addr))
    }

    /// `ssh -O WORD`: to the shared login's master, on this machine. `None`: it did not answer.
    async fn control(&self, plan: &Plan, word: &str) -> Option<bool> {
        let mut c = self.command(plan);
        c.arg("-O").arg(word).arg("--").arg(&self.addr.host);
        tokio::time::timeout(LOCAL_WAIT, c.status()).await.ok()?.ok().map(|s| s.success())
    }

    /// The shared login, there or started. False: there is none, and each connection logs in.
    async fn login(&self, plan: &Plan) -> Result<bool, String> {
        let (starts, lock) = match &plan.sharing {
            Sharing::Off => return Ok(false),
            Sharing::Ours(p) => (true, Some(p.with_extension("lock"))),
            Sharing::Users { starts, lock } => (*starts, lock.clone()),
        };
        // One at a time, over every hostside of this user: of two that start a master at once, one would
        // stay behind with nobody using it. And two would ask for the passphrase together.
        let _turn = self.turn.lock().await;
        let _lock = match &lock {
            Some(p) => Some(self.lock(p).await?),
            None => None,
        };
        match self.control(plan, "check").await {
            Some(true) => return Ok(true),
            Some(false) if starts => {}
            _ => return Ok(false),
        }
        // In the foreground, with the terminal: ssh asks for what it needs to, and says itself what fails.
        // Without a remote command, so nothing of the host's but ssh's own (cleaned) banner reaches the terminal.
        let mut c = self.command(plan);
        c.args(["-o", "ControlMaster=auto"]);
        if let Sharing::Ours(_) = plan.sharing {
            c.args(["-o", "ControlPersist=60"]);
        }
        c.arg("-fN").arg("--").arg(&self.addr.host).stderr(Stdio::inherit());
        let mut child = c.spawn().map_err(|e| format!("ssh: {e}"))?;
        let st = match tokio::time::timeout(LOGIN_WAIT, child.wait()).await {
            Ok(st) => st.map_err(|e| format!("ssh: {e}"))?,
            Err(_) => {
                end(&mut child).await;
                return Err(self.slow());
            }
        };
        if !st.success() {
            return Err(format!("ssh could not log in to {} (its own message is above)", self.addr.host));
        }
        Ok(self.control(plan, "check").await == Some(true))
    }

    fn slow(&self) -> String {
        format!("the ssh login to {} did not finish in {} s", self.addr.host, LOGIN_WAIT.as_secs())
    }

    /// The lock file, held: other hostsides wait here while one logs in.
    async fn lock(&self, path: &Path) -> Result<std::fs::File, String> {
        use std::os::unix::fs::OpenOptionsExt;
        let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).mode(0o600).open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut waits = 0u32;
        let since = tokio::time::Instant::now();
        while rustix::fs::flock(&f, rustix::fs::FlockOperation::NonBlockingLockExclusive).is_err() {
            if waits == 60 {
                eprintln!("hostside: waiting for another hostside's ssh login to {}", self.addr.host);
            }
            if since.elapsed() > LOGIN_WAIT + LOCAL_WAIT * 3 {
                return Err(format!("another hostside has been logging in to {} for too long; it holds {}", self.addr.host, path.display()));
            }
            waits += 1;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Ok(f)
    }

    async fn dial(&self, plan: &Plan, shared: bool) -> Result<Conn, Fail> {
        let mut c = self.command(plan);
        c.args(["-o", "ControlMaster=no"]);
        if shared {
            // Out of the terminal's reach: a Ctrl-C is hostside's to act on (it stops the command over there, which
            // takes a connection), and nothing is left to ask for.
            c.args(["-o", "BatchMode=yes"]).process_group(0);
        }
        c.arg("--").arg(&self.addr.host).arg(FAR);
        c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = c.spawn().map_err(|e| Fail::Said(format!("ssh: {e}")))?;
        let (Some(stdin), Some(stdout), Some(stderr)) = (child.stdin.take(), child.stdout.take(), child.stderr.take()) else {
            return Err(Fail::Said("ssh was started without its pipes".into()));
        };
        let said = Arc::new(Mutex::new(String::new()));
        let drained = tokio::spawn(drain(stderr, said.clone(), !shared));
        let mut stdout = stdout;
        let hello = async {
            match shared {
                true => tokio::time::timeout(SHARED_WAIT, hello(&mut stdout)).await.ok(),
                // This one logs in too.
                false if matches!(plan.sharing, Sharing::Off | Sharing::Users { .. }) => tokio::time::timeout(LOGIN_WAIT, hello(&mut stdout)).await.ok(),
                false => tokio::time::timeout(FRESH_WAIT, hello(&mut stdout)).await.ok(),
            }
        };
        let host = &self.addr.host;
        let first = match hello.await {
            None => {
                end(&mut child).await;
                return Err(Fail::Silent);
            }
            Some(Ok(line)) => line,
            Some(Err(e)) => return Err(Fail::Said(format!("reading from ssh: {e}"))),
        };
        if let Some(rest) = first.strip_prefix(HELLO.as_bytes()).and_then(|r| r.strip_suffix(b"\n")) {
            if rest == b" ok" {
                return Ok(Conn::Ssh(Box::new(Ssh { stdin, stdout, _child: child, out: Vec::new(), sent: 0, ended: false, head: [0; 4], got: 0, left: 0, over: false })));
            }
            if let Some(why) = rest.strip_prefix(b" err ") {
                return Err(Fail::Said(format!("on {host}: {}", short(&String::from_utf8_lossy(why)))));
            }
        }
        if first.starts_with(b"hostside-dial ") {
            return Err(Fail::Said(format!("the hostside on {host} speaks another version of this connection: use the same version on both sides")));
        }
        if !first.is_empty() {
            return Err(Fail::Said(format!(
                "{host} printed something before hostside could answer: \"{}\"; the startup files of the login shell there (~/.bashrc) must print nothing for a command run over ssh",
                short(String::from_utf8_lossy(&first).trim_end())
            )));
        }
        // stdout ended with nothing on it: how ssh, or the far shell, ended says which side failed.
        let code = match tokio::time::timeout(LOCAL_WAIT, child.wait()).await {
            Ok(Ok(st)) => st.code(),
            _ => None,
        };
        let _ = tokio::time::timeout(Duration::from_secs(1), drained).await;
        let said = said.lock().map(|s| s.clone()).unwrap_or_default();
        let why = match code {
            Some(255) if shared && said.contains("session request failed") => {
                return Err(Fail::NoSession(format!("{host} takes no more sessions on one login (its sshd's MaxSessions), and ssh could not log in again without asking{}", tail(&said))))
            }
            Some(255) => format!("ssh could not connect to {host}, or lost the connection{}", tail(&said)),
            Some(127) => format!("there is no hostside on {host}'s PATH, as a command run over ssh there sees it{}", tail(&said)),
            Some(2) => format!("the hostside on {host} is too old for ssh:// addresses: install this version there, or forward its socket (docs/remote.md)"),
            _ => format!("hostside could not be started on {host}{}", tail(&said)),
        };
        Err(Fail::Said(why))
    }
}

/// Ends an ssh that may be asking on the terminal: asked first, so that it turns the echo on again.
async fn end(child: &mut Child) {
    if let Some(pid) = child.id().and_then(|p| rustix::process::Pid::from_raw(p as i32)) {
        let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
    }
    let _ = tokio::time::timeout(Duration::from_secs(1), child.wait()).await;
}

/// The first line from the far side, its newline included; what there was when it ended or grew too long
/// without one. Byte by byte: what follows the line is the connection's.
async fn hello(from: &mut ChildStdout) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    while line.len() < HELLO_MAX && from.read(&mut b).await? == 1 {
        line.push(b[0]);
        if b[0] == b'\n' {
            break;
        }
    }
    Ok(line)
}

/// ssh's stderr, read to its end so that ssh never waits on it: its start kept, and with `live` each
/// line shown as it comes, escaped (ssh asks on the terminal itself; this is what it says around that).
async fn drain(stderr: ChildStderr, kept: Arc<Mutex<String>>, live: bool) {
    let mut r = BufReader::new(stderr);
    let mut line = Vec::new();
    loop {
        line.clear();
        // A line is cut at 4 KiB: a host that never ends one fills no memory.
        match (&mut r).take(4096).read_until(b'\n', &mut line).await {
            Ok(n) if n > 0 => {}
            _ => return,
        }
        let text = String::from_utf8_lossy(&line);
        let text = text.trim_end();
        if text.is_empty() {
            continue;
        }
        let first = kept.lock().map(|mut k| {
            let room = k.len() + text.len() < STDERR_MAX;
            if room {
                k.push_str(text);
                k.push('\n');
            }
            room
        });
        if live && first.unwrap_or(false) {
            eprintln!("{}", escape_display(text));
        }
    }
}

/// The last lines of what ssh or the far shell said, to end a message with: escaped, short.
fn tail(said: &str) -> String {
    let lines: Vec<&str> = said.lines().filter(|l| !l.trim().is_empty() && !l.contains("disabling multiplexing")).collect();
    let last = lines[lines.len().saturating_sub(3)..].iter().map(|l| short(l)).collect::<Vec<_>>().join("; ");
    if last.is_empty() { String::new() } else { format!(": {last}") }
}

fn short(s: &str) -> String {
    let mut out: String = escape_display(s).chars().take(300).collect();
    out.truncate(out.trim_end().len());
    out
}

/// What `ssh -G` printed, read into a plan.
fn plan(config: &str, dir: Option<&Path>, addr: &Address) -> Plan {
    let get = |k: &str| config.lines().find_map(|l| l.split_once(' ').filter(|(n, _)| n.eq_ignore_ascii_case(k))).map(|(_, v)| v.trim());
    let mut extra = Vec::new();
    let mut set = |s: &str| extra.extend(["-o".to_string(), s.to_string()]);
    if matches!(get("serveraliveinterval"), None | Some("0")) {
        set("ServerAliveInterval=10");
        set("ServerAliveCountMax=3");
    }
    if matches!(get("connecttimeout"), None | Some("none")) {
        set("ConnectTimeout=15");
    }
    // Names the login: what the address says, and what the user's config makes of it.
    let id = {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(addr.to_string());
        for k in ["hostname", "user", "port", "proxyjump", "proxycommand", "identityfile"] {
            h.update(format!("\n{k} {}", get(k).unwrap_or("")));
        }
        h.finalize().iter().take(8).map(|b| format!("{b:02x}")).collect::<String>()
    };
    let ours = dir.map(|d| d.join(id));
    let sharing = match get("controlpath").filter(|p| *p != "none") {
        Some(_) => Sharing::Users {
            starts: !matches!(get("controlpersist"), None | Some("no")) && !matches!(get("controlmaster"), None | Some("no" | "false")),
            lock: ours.map(|p| p.with_extension("lock")),
        },
        None => match ours.filter(|p| control_arg(p).is_some()) {
            Some(p) => Sharing::Ours(p),
            None => Sharing::Off,
        },
    };
    Plan { sharing, extra }
}

/// A control path as ssh's `-o` takes it; `None` for one it cannot take: too long, or with characters its config
/// language reads.
fn control_arg(p: &Path) -> Option<String> {
    let s = p.to_str()?;
    if s.len() > CONTROL_MAX || s.contains(['"', '\\', '$', '\'']) || s.chars().any(char::is_control) {
        return None;
    }
    Some(format!("\"{}\"", s.replace('%', "%%")))
}

/// Where our control sockets are: a directory only the user can enter, since who connects to one uses the login.
/// `None` where there is no such place; connections then log in one by one.
fn control_dir() -> Option<PathBuf> {
    let var = |k| std::env::var_os(k).map(PathBuf::from).filter(|p| p.is_absolute());
    let dir = match var("XDG_RUNTIME_DIR") {
        Some(d) if d.is_dir() => d.join("hostside-ssh"),
        _ => var("HOME")?.join(".hostside").join("ssh"),
    };
    private_dir(&dir, rustix::process::geteuid().as_raw()).then_some(dir)
}

/// `dir`, made if it is not there: a real directory of `uid`'s, closed to everyone else.
fn private_dir(dir: &Path, uid: u32) -> bool {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let _ = std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir);
    std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir() && m.uid() == uid && m.mode() & 0o077 == 0)
}

/// A connection to a broker: its socket on this machine, or ssh's two pipes.
#[derive(Debug)]
pub enum Conn {
    Unix(UnixStream),
    Ssh(Box<Ssh>),
}

/// ssh's pipes, and the frames on them. A write is taken whole into a frame and may wait there: a writer
/// flushes before it waits for anything else. Dropping it ends that ssh.
#[derive(Debug)]
pub struct Ssh {
    stdin: ChildStdin,
    stdout: ChildStdout,
    _child: Child,
    /// Frames not yet in the pipe, from `sent` on.
    out: Vec<u8>,
    sent: usize,
    /// Our end was said. stdin stays open: its closing tells the far side that we are gone.
    ended: bool,
    /// The length being read, `got` of its bytes so far; then the bytes `left` in its frame.
    head: [u8; 4],
    got: usize,
    left: usize,
    /// The far end was said.
    over: bool,
}

/// The link ended with no end said: never what a broker that closes a connection looks like.
pub const LOST: &str = "the ssh connection was lost";

fn lost() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionReset, LOST)
}

impl Ssh {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.sent < self.out.len() {
            match std::task::ready!(Pin::new(&mut self.stdin).poll_write(cx, &self.out[self.sent..]))? {
                0 => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                n => self.sent += n,
            }
        }
        self.out.clear();
        self.sent = 0;
        Poll::Ready(Ok(()))
    }

    fn poll_frames(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        while self.left == 0 && !self.over {
            let mut head = ReadBuf::new(&mut self.head[self.got..]);
            std::task::ready!(Pin::new(&mut self.stdout).poll_read(cx, &mut head))?;
            match head.filled().len() {
                0 => return Poll::Ready(Err(lost())),
                n => self.got += n,
            }
            if self.got == 4 {
                self.got = 0;
                self.left = u32::from_be_bytes(self.head) as usize;
                self.over = self.left == 0;
                if self.left > FRAME_MAX {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, "the far side sent what is not a frame")));
                }
            }
        }
        if self.over || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let want = self.left.min(buf.remaining());
        let mut part = ReadBuf::new(buf.initialize_unfilled_to(want));
        std::task::ready!(Pin::new(&mut self.stdout).poll_read(cx, &mut part))?;
        let n = part.filled().len();
        if n == 0 {
            return Poll::Ready(Err(lost()));
        }
        buf.advance(n);
        self.left -= n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for Conn {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Conn::Unix(s) => Pin::new(s).poll_read(cx, buf),
            Conn::Ssh(s) => s.poll_frames(cx, buf),
        }
    }
}

impl AsyncWrite for Conn {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Conn::Unix(s) => Pin::new(s).poll_write(cx, buf),
            Conn::Ssh(s) => {
                std::task::ready!(s.poll_drain(cx))?;
                if s.ended {
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                }
                let n = buf.len().min(FRAME_MAX);
                // An empty frame would say the end.
                if n > 0 {
                    s.out.extend_from_slice(&(n as u32).to_be_bytes());
                    s.out.extend_from_slice(&buf[..n]);
                    if let Poll::Ready(Err(e)) = s.poll_drain(cx) {
                        return Poll::Ready(Err(e));
                    }
                }
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Conn::Unix(s) => Pin::new(s).poll_flush(cx),
            Conn::Ssh(s) => s.poll_drain(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Conn::Unix(s) => Pin::new(s).poll_shutdown(cx),
            Conn::Ssh(s) => {
                if !s.ended {
                    s.ended = true;
                    s.out.extend_from_slice(&[0; 4]);
                }
                s.poll_drain(cx)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> Result<Address, String> {
        Address::parse(s).expect("an ssh:// address")
    }

    #[test]
    fn addresses() {
        for s in ["ssh://box", "ssh://proj@box.example.com", "ssh://a.b_c-d@example.com:2222", "ssh://192.0.2.7", "ssh://proj@[2001:db8::1]:22", "ssh://[::1]"] {
            assert_eq!(addr(s).unwrap().to_string(), s);
        }
        assert_eq!(addr("ssh://box/").unwrap().to_string(), "ssh://box");
        assert!(Address::parse("/run/hostside/al/api.sock").is_none() && Address::parse("ssh:/box").is_none());
        for s in [
            "ssh://", "ssh://-oProxyCommand=x", "ssh://-l@box", "ssh://@box", "ssh://u:p@box", "ssh://box:0", "ssh://box:65536", "ssh://box:+22",
            "ssh://box:", "ssh://box/run/x.sock", "ssh://box?x", "ssh://a b", "ssh://$(id)", "ssh://`id`@box", "ssh://box;id", "ssh://a\nb", "ssh://[box]",
            "ssh://[::1", "ssh://[::1]22", "ssh://[-x]", "ssh://%h", "ssh://b\u{f6}x", "ssh://a@-b@box",
        ] {
            assert!(addr(s).is_err(), "{s:?}");
        }
        assert!(!addr("ssh://a\u{1b}[2J").unwrap_err().contains('\u{1b}'));
    }

    #[test]
    fn plans_follow_the_users_config() {
        let a = addr("ssh://box").unwrap();
        let dir = Path::new("/run/user/1000/hostside-ssh");
        let bare = "controlmaster false\nserveraliveinterval 0\nconnecttimeout none\ncontrolpersist no\nhostname box\nuser al\nport 22\n";
        let p = plan(bare, Some(dir), &a);
        let Sharing::Ours(path) = &p.sharing else { panic!("{p:?}") };
        assert!(path.starts_with(dir));
        assert!(p.extra.contains(&"ServerAliveInterval=10".to_string()) && p.extra.contains(&"ConnectTimeout=15".to_string()));
        // Another user or port there is another login.
        assert_ne!(plan(&bare.replace("user al", "user bo"), Some(dir), &a).sharing, p.sharing);
        assert_eq!(plan(bare, None, &a).sharing, Sharing::Off);
        assert_eq!(plan(bare, Some(Path::new(&format!("/{}", "x".repeat(90)))), &a).sharing, Sharing::Off, "too long for a socket");
        // What the user's config sets is left alone.
        let own = plan("controlpath /home/al/.ssh/cm-1\ncontrolmaster auto\ncontrolpersist 300\nserveraliveinterval 60\nconnecttimeout 5\n", Some(dir), &a);
        assert!(own.extra.is_empty() && matches!(own.sharing, Sharing::Users { starts: true, .. }), "{own:?}");
        for c in ["controlpath /x\ncontrolmaster auto\ncontrolpersist no\n", "controlpath /x\ncontrolmaster false\ncontrolpersist yes\n"] {
            assert!(matches!(plan(c, Some(dir), &a).sharing, Sharing::Users { starts: false, .. }), "{c}");
        }
    }

    #[test]
    fn control_paths_ssh_would_misread_are_not_used() {
        assert_eq!(control_arg(Path::new("/a b/50%/x")).as_deref(), Some("\"/a b/50%%/x\""));
        for p in ["/a\"b", "/a\\b", "/${HOME}/x", "/a\nb"] {
            assert_eq!(control_arg(Path::new(p)), None, "{p:?}");
        }
    }

    #[test]
    fn the_control_directory_is_the_users_alone() {
        use std::os::unix::fs::PermissionsExt;
        let top = std::env::temp_dir().join(format!("hs-ctl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&top);
        let me = rustix::process::geteuid().as_raw();
        let dir = top.join("a").join("ssh");
        assert!(private_dir(&dir, me));
        assert!(!private_dir(&dir, me + 1));
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(!private_dir(&dir, me));
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&dir, top.join("link")).unwrap();
        assert!(!private_dir(&top.join("link"), me));
        std::fs::remove_dir_all(&top).unwrap();
    }
}
