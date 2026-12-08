//! The proxy's process (docs/runner.md, *The proxy's process*): `hostside-proxy`,
//! started by the runner with the listening socket as fd 3 and a control
//! channel of JSON lines on stdin and stdout. The runner links nothing of
//! the proxy (H-8): it starts the binary and speaks these few lines. What
//! the proxy writes to its stderr is drained and counted, never kept.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::io;
use std::os::unix::io::RawFd;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{ChildStderr, ChildStdin, ChildStdout};
use tokio::sync::{mpsc, watch};

use crate::linux::{JailerDrop, Pidfd, ProxyDrop};
use crate::meta::NameCounts;
use crate::spawner::Spawner;

/// The ports a policy allows in this slice.
pub const PORTS: [u16; 1] = [443];
/// The resolver's bounds for the proxy (glibc's `RES_OPTIONS`): a lookup that never answers
/// releases its place after 2 s and 2 attempts, so the proxy's eight places at once are not
/// held for ever by a name that will not resolve.
pub const RES_OPTIONS: &str = "timeout:2 attempts:2";
/// How long the runner waits for the proxy's `ready`.
pub const READY_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the runner waits for an answer on the control channel.
pub const REPLY_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the proxy has to exit after its shutdown.
pub const EXIT_TIMEOUT: Duration = Duration::from_secs(5);
/// The proxy's answers waiting to be read, at most. The runner asks one thing at a time and
/// drops a late answer before it asks the next, so a proxy that is the runner's own never has
/// more than one waiting: one that writes lines nobody asked for past this is a compromised
/// proxy (it parses a hostile guest's bytes), and it is killed, its guest with it. Without the
/// bound its lines would grow the runner's memory until the unit's `MemoryMax` ended every guest.
pub const QUEUE_MAX: usize = 4;
/// Lines of the proxy's that are none of its answers (or over [`LINE_MAX`]), at most, before
/// the proxy is killed: they are never queued, but each is a line of the runner's log.
pub const UNKNOWN_MAX: u32 = 8;

/// What a guest may reach, as the broker set it: names, exact, and `allow-all`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub names: Vec<String>,
    #[serde(default)]
    pub any_name: bool,
}

#[derive(Serialize)]
struct PolicyLine<'a> {
    op: &'static str,
    names: &'a [String],
    ports: &'static [u16],
    any_name: bool,
}

#[derive(Serialize)]
struct Op<'a> {
    op: &'a str,
}

/// The proxy's counters, as its last line gives them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counters {
    #[serde(default)]
    pub tunnels_open: u64,
    #[serde(default)]
    pub granted: u64,
    #[serde(default)]
    pub refused: BTreeMap<String, u64>,
    #[serde(default)]
    pub egress_bytes: u64,
    #[serde(default)]
    pub ingress_bytes: u64,
    /// By hostname (ADR-0009): carried into the guest's `last_end.usage`, never logged.
    #[serde(default)]
    pub names: BTreeMap<String, NameCounts>,
}

/// The most names a proxy's counters carry: its 256 and `(others)`.
const NAMES_MAX: usize = 257;
/// The one entry of `names` that is not a hostname: the names past the proxy's 256.
const OTHERS: &str = "(others)";

impl Counters {
    /// Keeps of `names` only what a proxy that works sends: hostnames as the proxy counts them
    /// (lower-case, as a policy's exact names are judged) and `(others)`, 257 at most, each
    /// with refusals under short lower-case words. The record and the broker's audit take
    /// these as they are, so a proxy that was taken over puts no other string there.
    fn keep_names_alone(&mut self) {
        self.names.retain(|name, _| name == OTHERS || (!name.contains('*') && crate::id::name_fault(name).is_none()));
        while self.names.len() > NAMES_MAX {
            self.names.pop_last();
        }
        for counts in self.names.values_mut() {
            counts.refused.retain(|word, _| !word.is_empty() && word.len() <= 32 && word.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Inbound {
    Ready {
        ready: bool,
    },
    Ok {
        ok: bool,
    },
    Counters {
        counters: Counters,
    },
}

#[derive(Debug)]
pub enum ProxyError {
    Spawn(io::Error),
    Io(io::Error),
    /// The proxy is gone: its exit status, if it has one.
    Gone(Option<ExitStatus>),
    TimedOut(&'static str),
    Bad(&'static str),
}

impl std::fmt::Display for ProxyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProxyError::Spawn(e) => write!(f, "the proxy did not start: {e}"),
            ProxyError::Io(e) => write!(f, "the proxy's control channel: {e}"),
            ProxyError::Gone(Some(s)) => write!(f, "the proxy is gone ({s})"),
            ProxyError::Gone(None) => f.write_str("the proxy is gone"),
            ProxyError::TimedOut(w) => write!(f, "the proxy did not answer {w} in time"),
            ProxyError::Bad(w) => write!(f, "the proxy's answer: {w}"),
        }
    }
}

impl From<io::Error> for ProxyError {
    fn from(e: io::Error) -> Self {
        ProxyError::Io(e)
    }
}

enum Msg {
    Ready,
    Ok,
    Counters(Counters),
    Gone,
}

/// What may be logged of a proxy's stderr: how much came in.
#[derive(Default)]
pub struct StderrCounts {
    pub lines: AtomicU64,
    pub bytes: AtomicU64,
}

/// Everything the child needs before its exec, prepared in the parent.
#[derive(Clone)]
pub struct ProxySpec {
    pub path: std::path::PathBuf,
    /// `--own <prefix>` for each of the config's `own_addresses`.
    pub own: Vec<String>,
    pub uid: u32,
    pub gid: u32,
    /// The listener, already bound: it becomes fd 3.
    pub listener: RawFd,
    /// `…/proxies/<id>/cgroup.procs`.
    pub cgroup_procs: CString,
}

pub struct ProxyProcess {
    pid: u32,
    /// Opened right after the fork, before the waiter thread can reap it: every signal the
    /// runner sends the proxy goes through it, never through the pid.
    pidfd: Arc<Pidfd>,
    stdin: Option<ChildStdin>,
    rx: mpsc::Receiver<Msg>,
    last: Counters,
    /// None while it runs; `Some(status)` once it has ended (`None` inside when the status is unknown).
    exited: watch::Receiver<Option<Option<ExitStatus>>>,
    pub stderr: Arc<StderrCounts>,
}

impl ProxyProcess {
    /// Starts the proxy with the first policy line, from the spawner's thread.
    pub async fn start(spawner: &Spawner, spec: ProxySpec, policy: &Policy) -> Result<ProxyProcess, ProxyError> {
        let ProxySpec { path, own, uid, gid, listener, cgroup_procs } = spec;
        let mut cmd = Command::new(&path);
        for prefix in &own {
            cmd.arg("--own").arg(prefix);
        }
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        // Its whole environment: nothing of the runner's own reaches the proxy.
        cmd.env_clear();
        cmd.env("RES_OPTIONS", RES_OPTIONS);
        let nofile = crate::linux::nofile_for_child().map_err(ProxyError::Spawn)?;
        let drop = ProxyDrop { uid, gid, fd3: listener, cgroup_procs, parent_pid: spawner.parent_pid(), cap_last_cap: crate::linux::cap_last_cap(), nofile };
        // Safety: the closure makes syscalls alone (dup2, prctl, setgroups, setgid, setuid,
        // capset, open, write, close): nothing allocates and no lock is taken.
        unsafe {
            cmd.pre_exec(move || drop.apply());
        }
        let mut child = spawner.spawn(cmd).await.map_err(ProxyError::Spawn)?;
        // From here every failure ends the proxy before it comes back: a Drop only closes its
        // stdin, and a proxy that does not exit then would hold its cgroup (and its slot's next
        // boot) for ever.
        let pid = child.id();
        let pidfd = match Pidfd::open(pid) {
            Ok(p) => Arc::new(p),
            Err(e) => {
                // Not waited for yet, so the pid is still the child's: std's kill is safe here.
                crate::spawner::kill_and_reap(&mut child);
                return Err(ProxyError::Spawn(e));
            }
        };
        let stdin = child.stdin.take().expect("stdin is piped");
        let stdout = child.stdout.take().expect("stdout is piped");
        let stderr = child.stderr.take().expect("stderr is piped");
        let mut exited = crate::spawner::wait_in_thread(format!("hostside-proxy-wait-{pid}"), child).map_err(|(e, _)| ProxyError::Spawn(e))?;
        let streams = (|| -> io::Result<(ChildStdin, ChildStdout, ChildStderr)> {
            Ok((ChildStdin::from_std(stdin)?, ChildStdout::from_std(stdout)?, ChildStderr::from_std(stderr)?))
        })();
        let (stdin, stdout, stderr) = match streams {
            Ok(s) => s,
            Err(e) => {
                end_unstarted(pid, &pidfd, &mut exited).await;
                return Err(ProxyError::Io(e));
            }
        };
        let (tx, rx) = mpsc::channel(QUEUE_MAX);
        let stderr_counts = Arc::new(StderrCounts::default());
        tokio::spawn(drain_stderr(stderr, stderr_counts.clone()));
        tokio::spawn(read_stdout(stdout, tx, pidfd.clone()));
        let mut p = ProxyProcess { pid, pidfd, stdin: Some(stdin), rx, last: Counters::default(), exited, stderr: stderr_counts };
        if let Err(e) = p.first_policy(policy).await {
            end_unstarted(pid, &p.pidfd, &mut p.exited).await;
            return Err(e);
        }
        Ok(p)
    }

    /// The start's policy, and `ready` awaited.
    async fn first_policy(&mut self, policy: &Policy) -> Result<(), ProxyError> {
        self.send_op(&PolicyLine { op: "policy", names: &policy.names, ports: &PORTS, any_name: policy.any_name }).await?;
        match self.expect("ready", READY_TIMEOUT).await? {
            Msg::Ready => Ok(()),
            _ => Err(ProxyError::Bad("another answer than ready")),
        }
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// The proxy's end, as a watch: `Some` once it has exited.
    pub fn exit_watch(&self) -> watch::Receiver<Option<Option<ExitStatus>>> {
        self.exited.clone()
    }

    /// A line to the proxy, written under a limit: a proxy that stopped reading its stdin (it
    /// is a guest's, and may be flooded) must not hold a turn.
    async fn send_line(&mut self, line: Vec<u8>) -> Result<(), ProxyError> {
        use tokio::io::AsyncWriteExt;
        let mut stdin = self.stdin.take().ok_or(ProxyError::Gone(None))?;
        let written = tokio::time::timeout(REPLY_TIMEOUT, stdin.write_all(&line)).await;
        match written {
            Ok(Ok(())) => {
                self.stdin = Some(stdin);
                Ok(())
            }
            Ok(Err(e)) => Err(ProxyError::Io(e)),
            Err(_) => Err(ProxyError::TimedOut("the writing of a line")),
        }
    }

    async fn send_op<T: Serialize>(&mut self, body: &T) -> Result<(), ProxyError> {
        // An answer still waiting is a late one (its question timed out): never the next one's.
        while let Ok(m) = self.rx.try_recv() {
            if !matches!(m, Msg::Gone) {
                tracing::debug!(pid = self.pid, "a late answer of the proxy's dropped");
            }
        }
        let mut line = serde_json::to_vec(body).map_err(|_| ProxyError::Bad("a line that does not encode"))?;
        line.push(b'\n');
        self.send_line(line).await
    }

    async fn expect(&mut self, what: &'static str, limit: Duration) -> Result<Msg, ProxyError> {
        let msg = match tokio::time::timeout(limit, self.rx.recv()).await {
            Err(_) => return Err(ProxyError::TimedOut(what)),
            Ok(None) => Msg::Gone,
            Ok(Some(m)) => m,
        };
        match msg {
            Msg::Gone => Err(ProxyError::Gone(self.exit_status())),
            m => Ok(m),
        }
    }

    /// Swaps the policy; `ok` is awaited.
    pub async fn set_policy(&mut self, policy: &Policy) -> Result<(), ProxyError> {
        self.send_op(&PolicyLine { op: "policy", names: &policy.names, ports: &PORTS, any_name: policy.any_name }).await?;
        match self.expect("ok", REPLY_TIMEOUT).await? {
            Msg::Ok => Ok(()),
            _ => Err(ProxyError::Bad("another answer than ok")),
        }
    }

    /// The counters now.
    pub async fn counters(&mut self) -> Result<Counters, ProxyError> {
        self.send_op(&Op { op: "counters" }).await?;
        match self.expect("counters", REPLY_TIMEOUT).await? {
            Msg::Counters(c) => {
                self.last = c.clone();
                Ok(c)
            }
            _ => Err(ProxyError::Bad("another answer than the counters")),
        }
    }

    /// The last counters the proxy gave.
    pub fn last_counters(&self) -> Counters {
        self.last.clone()
    }

    /// `shutdown`: the last counters, then the exit. After this the proxy is gone, whatever it did.
    pub async fn shutdown(self) -> Counters {
        self.shutdown_checked().await.0
    }

    /// `shutdown`: returns `(last_counters, exited)`. `exited == false` means the proxy survived `SIGKILL`.
    pub async fn shutdown_checked(mut self) -> (Counters, bool) {
        let last = match self.send_op(&Op { op: "shutdown" }).await {
            Err(e) => {
                tracing::warn!(error = %e, pid = self.pid, "the proxy's shutdown was not written");
                None
            }
            Ok(()) => match self.expect("counters", REPLY_TIMEOUT).await {
                Ok(Msg::Counters(c)) => Some(c),
                Ok(_) => {
                    tracing::warn!(pid = self.pid, "the proxy answered shutdown with something else");
                    None
                }
                Err(e) => {
                    tracing::warn!(error = %e, pid = self.pid, "the proxy gave no last counters");
                    None
                }
            },
        };
        if let Some(c) = &last {
            self.last = c.clone();
        }
        self.stdin = None; // stdin's end is a shutdown too
        let first: Option<Option<ExitStatus>> = match tokio::time::timeout(EXIT_TIMEOUT, self.exited.wait_for(|s| s.is_some())).await {
            Ok(Ok(s)) => *s,
            _ => None,
        };
        let (status, exited): (Option<ExitStatus>, bool) = match first {
            Some(s) => (s, true),
            None => {
                tracing::warn!(pid = self.pid, "the proxy did not exit after its shutdown: SIGKILL");
                let _ = self.pidfd.kill();
                match tokio::time::timeout(EXIT_TIMEOUT, self.exited.wait_for(|s| s.is_some())).await {
                    Ok(Ok(s)) => ((*s).flatten(), true),
                    _ => (None, !self.pidfd.unreaped()),
                }
            }
        };
        tracing::info!(
            pid = self.pid,
            exited,
            status = status.map(|s| s.to_string()).unwrap_or_else(|| "unknown".into()).as_str(),
            stderr_lines = self.stderr.lines.load(Ordering::Relaxed),
            stderr_bytes = self.stderr.bytes.load(Ordering::Relaxed),
            "the proxy exited"
        );
        (self.last.clone(), exited)
    }

    pub fn exit_status(&self) -> Option<ExitStatus> {
        match &*self.exited.borrow() {
            None => None,
            Some(s) => *s,
        }
    }

    /// A line written as it is (the tests' way to a proxy's "a line that does not parse").
    pub async fn send_raw(&mut self, line: &[u8]) -> Result<(), ProxyError> {
        self.send_line(line.to_vec()).await
    }

    /// Waits (no longer than [`EXIT_TIMEOUT`]) for the proxy to exit on its own.
    pub async fn exited(&mut self) -> Option<ExitStatus> {
        match tokio::time::timeout(EXIT_TIMEOUT, self.exited.wait_for(|s| s.is_some())).await {
            Ok(Ok(s)) => (*s).flatten(),
            _ => None,
        }
    }

}

/// A proxy whose start failed after its fork: SIGKILL through its pidfd, and its reaping awaited
/// ([`EXIT_TIMEOUT`] at most), so a failed start leaves no proxy behind.
pub(crate) async fn end_unstarted(pid: u32, pidfd: &Pidfd, exited: &mut watch::Receiver<Option<Option<ExitStatus>>>) {
    let _ = pidfd.kill();
    if tokio::time::timeout(EXIT_TIMEOUT, exited.wait_for(|s| s.is_some())).await.is_err() {
        tracing::error!(pid, "a proxy whose start failed survived SIGKILL for 5 s");
    }
}

impl Drop for ProxyProcess {
    fn drop(&mut self) {
        // Dropping without a shutdown (a runner shutting down): stdin's end tells the proxy.
        self.stdin = None;
    }
}

/// The most one line of the proxy's may hold. Its counters carry up to 257 names (256 and
/// `"(others)"`) of up to 253 bytes, each with every word at its largest: about 203 KiB (a
/// test below builds it). Four queued at most ([`QUEUE_MAX`]), so a proxy holds about 1 MiB of
/// the runner's at worst.
const LINE_MAX: usize = 256 * 1024;

/// Reads one line of at most `LINE_MAX` bytes: `Ok(None)` at the end, `Ok(Some(None))` for a
/// line too long (read to its end and dropped, counted), `Ok(Some(Some(line)))` otherwise.
pub(crate) async fn read_line_bounded<R: tokio::io::AsyncBufRead + Unpin>(reader: &mut R) -> io::Result<Option<Option<Vec<u8>>>> {
    let mut line = Vec::new();
    let mut too_long = false;
    loop {
        let buf = match reader.fill_buf().await {
            Ok(b) => b,
            Err(e) => return Err(e),
        };
        if buf.is_empty() {
            return Ok(if line.is_empty() && !too_long { None } else { Some(if too_long { None } else { Some(line) }) });
        }
        let n = buf.iter().position(|&b| b == b'\n').map(|p| p + 1).unwrap_or(buf.len());
        let complete = buf[n - 1] == b'\n';
        if !too_long && line.len() + n > LINE_MAX {
            too_long = true;
            line.clear();
        }
        if !too_long {
            line.extend_from_slice(&buf[..n]);
        }
        reader.consume(n);
        if complete {
            return Ok(Some(if too_long { None } else { Some(line) }));
        }
    }
}

/// The proxy's stdout, read into a queue of [`QUEUE_MAX`]. A line that finds the queue full, or
/// the [`UNKNOWN_MAX`]th line that is none of the proxy's answers, kills the proxy (through its
/// pidfd) and stops the reading; its guest ends with it ([`end_the_guest_with_its_proxy`]).
async fn read_stdout(stdout: ChildStdout, tx: mpsc::Sender<Msg>, pidfd: Arc<Pidfd>) {
    let mut reader = BufReader::new(stdout);
    let mut unknown = 0u32;
    let flooded = |why: &'static str| {
        tracing::error!(why, "the proxy wrote what nobody asked for: killed, and its guest with it");
        let _ = pidfd.kill();
    };
    loop {
        let line = match read_line_bounded(&mut reader).await {
            Ok(None) => break,
            Ok(Some(None)) => {
                tracing::warn!("the proxy wrote a line over 256 KiB: dropped");
                unknown += 1;
                if unknown >= UNKNOWN_MAX {
                    flooded("lines it does not speak");
                    return;
                }
                continue;
            }
            Ok(Some(Some(line))) => line,
            Err(_) => break,
        };
        let text: String = String::from_utf8_lossy(&line).trim().to_string();
        let msg = match serde_json::from_str::<Inbound>(&text) {
            Ok(Inbound::Ready { ready: true }) => Some(Msg::Ready),
            Ok(Inbound::Ok { ok: true }) => Some(Msg::Ok),
            Ok(Inbound::Counters { mut counters }) => {
                counters.keep_names_alone();
                Some(Msg::Counters(counters))
            }
            Ok(_) | Err(_) => {
                // A line that is none of the three: counted, never logged (it is the proxy's, not ours).
                tracing::warn!(bytes = line.len(), "the proxy wrote a line the runner does not know");
                unknown += 1;
                if unknown >= UNKNOWN_MAX {
                    flooded("lines it does not speak");
                    return;
                }
                None
            }
        };
        if let Some(m) = msg {
            match tx.try_send(m) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    flooded("answers past the queue's bound");
                    return;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => return,
            }
        }
    }
    // The end of stdout: whatever is queued is still read, then the channel's end says `Gone`.
    let _ = tx.try_send(Msg::Gone);
}

/// A guest does not outlive its proxy: when the proxy ends while the guest runs (killed for a
/// flood, or failed on its own), the guest is killed through its pidfd, and its watching task
/// ends it as a `crash`. A proxy that ends after its guest (its shutdown) changes nothing.
pub fn end_the_guest_with_its_proxy(
    mut proxy_exit: watch::Receiver<Option<Option<ExitStatus>>>,
    mut guest_exit: watch::Receiver<Option<Option<ExitStatus>>>,
    guest: Arc<Pidfd>,
) -> tokio::task::JoinHandle<()> {
    let guest_now = guest_exit.clone();
    tokio::spawn(async move {
        tokio::select! {
            _ = proxy_exit.wait_for(|s| s.is_some()) => {
                if guest_now.borrow().is_none() {
                    tracing::error!("the guest's proxy ended while the guest ran: the guest is killed");
                    let _ = guest.kill();
                }
            }
            _ = guest_exit.wait_for(|s| s.is_some()) => {}
        }
    })
}

pub(crate) async fn drain_stderr(stderr: ChildStderr, counts: Arc<StderrCounts>) {
    let mut reader = BufReader::new(stderr);
    loop {
        match read_line_bounded(&mut reader).await {
            Ok(None) | Err(_) => break,
            Ok(Some(Some(line))) => {
                counts.bytes.fetch_add(line.len() as u64, Ordering::Relaxed);
                counts.lines.fetch_add(1, Ordering::Relaxed);
            }
            Ok(Some(None)) => {
                counts.lines.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    tracing::debug!(lines = counts.lines.load(Ordering::Relaxed), bytes = counts.bytes.load(Ordering::Relaxed), "the proxy's stderr closed");
}

/// The jailer's command, forked from the spawner's thread with the parent-death signal: its
/// stdio are the pipes the runner made (`std::io::pipe`: close on exec, so nothing leaks in).
pub async fn spawn_jailer(
    spawner: &Spawner,
    mut cmd: Command,
    stdin: std::io::PipeReader,
    stdout: std::io::PipeWriter,
    stderr: std::io::PipeWriter,
) -> io::Result<std::process::Child> {
    let drop = JailerDrop { parent_pid: spawner.parent_pid() };
    // Safety: prctl and getppid alone.
    unsafe {
        cmd.pre_exec(move || drop.apply());
    }
    cmd.stdin(Stdio::from(stdin)).stdout(Stdio::from(stdout)).stderr(Stdio::from(stderr));
    spawner.spawn(cmd).await
}

/// The exit status of a pid that is gone, for the words of a failure.
pub fn describe(status: Option<ExitStatus>) -> String {
    match status {
        Some(s) if s.code().is_some() => format!("exit code {}", s.code().unwrap()),
        Some(s) => format!("signal {}", s.signal().unwrap_or(0)),
        None => "no exit status".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn lines_are_bounded() {
        let long = [b"x".iter().cycle().take(LINE_MAX + 10).cloned().collect::<Vec<u8>>(), b"\n".to_vec(), b"{\"ok\":true}\n".to_vec()].concat();
        let mut r = BufReader::new(std::io::Cursor::new(long));
        assert_eq!(read_line_bounded(&mut r).await.unwrap(), Some(None), "a line over the limit is dropped, read to its end");
        assert_eq!(read_line_bounded(&mut r).await.unwrap(), Some(Some(b"{\"ok\":true}\n".to_vec())));
        assert_eq!(read_line_bounded(&mut r).await.unwrap(), None, "the end");
        let mut r = BufReader::new(std::io::Cursor::new(b"no newline at the end".to_vec()));
        assert_eq!(read_line_bounded(&mut r).await.unwrap(), Some(Some(b"no newline at the end".to_vec())));
    }

    /// The largest counters a proxy can give: 257 names (its 256 and `"(others)"`) of 253
    /// bytes, every one granted and refused by every word at the largest count, the totals
    /// too. It fits in a line, and reads back whole.
    #[tokio::test]
    async fn the_largest_counters_fit_in_a_line() {
        const WORDS: [&str; 15] = [
            "greeting", "command", "address_type", "bad_name", "not_allowed", "port", "no_answer", "lookup_timeout",
            "address_rule", "refused", "unreachable", "handshake_timeout", "policy_changed", "bad_frame", "cap",
        ];
        let label = "a".repeat(63);
        let every = |n: u64| WORDS.iter().map(|w| (w.to_string(), n)).collect::<BTreeMap<_, _>>();
        let mut names: BTreeMap<String, NameCounts> = (0..256)
            .map(|i| {
                let name = format!("{i:03}{}.{label}.{label}.{}", &label[3..], &label[2..]);
                assert_eq!(name.len(), 253);
                (name, NameCounts { granted: u64::MAX, refused: every(u64::MAX) })
            })
            .collect();
        names.insert("(others)".into(), NameCounts { granted: u64::MAX, refused: every(u64::MAX) });
        assert_eq!(names.len(), 257);
        assert!(names.keys().all(|n| n.len() <= 253));
        let c = Counters { tunnels_open: u64::MAX, granted: u64::MAX, refused: every(u64::MAX), egress_bytes: u64::MAX, ingress_bytes: u64::MAX, names };
        let line = format!("{}\n", serde_json::json!({ "counters": c }));
        assert!(line.len() < LINE_MAX, "{} bytes", line.len());
        let mut r = BufReader::new(std::io::Cursor::new(line.clone().into_bytes()));
        let read = read_line_bounded(&mut r).await.unwrap().unwrap().expect("not dropped");
        match serde_json::from_slice::<Inbound>(&read).unwrap() {
            Inbound::Counters { mut counters } => {
                assert_eq!(counters, c);
                counters.keep_names_alone();
                assert_eq!(counters, c, "the largest counters of a proxy that works are kept whole");
            }
            _ => panic!("not counters"),
        }
    }

    /// What a proxy that was taken over might put where names go: only hostnames as the proxy
    /// counts them, and `(others)`, reach the record and the audit, 257 at most.
    #[test]
    fn counters_keep_names_alone() {
        let one = |word: &str| NameCounts { granted: 1, refused: BTreeMap::from([(word.to_string(), 1)]) };
        let mut c = Counters::default();
        for name in ["github.com", "a-b.example.org", "(others)"] {
            c.names.insert(name.into(), one("not_allowed"));
        }
        let kept = c.names.clone();
        let long = format!("{}.com", "a".repeat(64));
        for junk in ["", "(other)", "localhost", "Example.com", "example.com.", "*.example.com", "example.4", "a b.com", "a\nb.com", "x\u{1b}[31m.com", "\"quoted\".com", "é.example.com", long.as_str()] {
            c.names.insert(junk.into(), one("not_allowed"));
        }
        c.keep_names_alone();
        assert_eq!(c.names, kept);
        // A refusal's word is a short lower-case word: anything else under a name goes.
        c.names.insert("example.com".into(), NameCounts { granted: 0, refused: BTreeMap::from([("address_rule".to_string(), 2), ("Not a word".to_string(), 1), (String::new(), 1), ("x".repeat(33), 1)]) });
        c.keep_names_alone();
        assert_eq!(c.names["example.com"].refused, BTreeMap::from([("address_rule".to_string(), 2)]));
        // Never more than a proxy's 256 and `(others)`.
        for i in 0..400 {
            c.names.insert(format!("n{i}.example.com"), NameCounts::default());
        }
        c.keep_names_alone();
        assert_eq!(c.names.len(), NAMES_MAX);
        assert!(c.names.contains_key("(others)"));
    }
}
