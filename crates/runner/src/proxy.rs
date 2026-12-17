//! The proxy's process (docs/runner.md, *The proxy's process*): `hostside-proxy`,
//! started by the runner with the listening socket as fd 3 and a control
//! channel of JSON lines on stdin and stdout. The runner links nothing of
//! the proxy (H-8): it starts the binary and speaks these few lines. What
//! the proxy writes to its stderr is drained and counted, never kept.

use std::collections::{BTreeMap, VecDeque};
use std::ffi::CString;
use std::io;
use std::os::unix::io::RawFd;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{ChildStderr, ChildStdin, ChildStdout};
use tokio::sync::{oneshot, watch};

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
/// The proxy's answers that nobody asked for, at most. Each answer goes to the question it
/// answers (the proxy answers in order, one line each) and is never queued; a proxy that is the
/// runner's own writes none past them, so one that writes more than this is a compromised proxy
/// (it parses a hostile guest's bytes), and it is killed, its guest with it. (`cap.rs` bounds
/// its front's queue of answers by the same number.)
pub const QUEUE_MAX: usize = 4;
/// How long a proxy may owe an answer and give none before it is taken for one that does not
/// answer: a question that gave up (its time ran out, or its caller went) still unanswered, and
/// nothing answered for this long, since that question was asked or since the last answer to
/// any question, whichever came later. The next question is then not asked, and the proxy is
/// killed (through its pidfd), its guest with it. A proxy that answers, however slowly, is never
/// killed so: each answer starts the time again. It is also the most a policy swap waits for
/// its `ok` from its asking, however the questions ahead of it are answered
/// ([`ProxyProcess::set_policy`]).
pub const SILENCE_MAX: Duration = Duration::from_secs(30);
/// Questions that gave up and still have no answer, at most, before a network read's question
/// is refused (not asked; the proxy left as it is): each keeps its place until its answer
/// comes, so a proxy that answers slower than it is read would otherwise have the runner keep
/// a place for every read. A policy swap and a shutdown are always asked.
pub const UNANSWERED_MAX: usize = 64;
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
    /// Turns the proxy's recording of connection attempts on (HS-111): only in the line after
    /// `ready`, and only once `ready` said the proxy keeps records.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    connections: bool,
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
    /// The name check's words under `log` (HS-71); left out when there are none.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub warned: BTreeMap<String, u64>,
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

/// The only words `warned` holds: the name check's four (docs/runner.md, *Refusal words*).
const WARNED_WORDS: [&str; 4] = ["tls_name", "tls_no_name", "tls_ech", "not_tls"];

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
            counts.warned.retain(|word, _| WARNED_WORDS.contains(&word.as_str()));
        }
        self.warned.retain(|word, _| WARNED_WORDS.contains(&word.as_str()));
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Inbound {
    /// `ready`, and whether the proxy keeps connection records (HS-111): a proxy from before
    /// it says nothing of `connections`, and is never asked.
    Ready {
        ready: bool,
        #[serde(default)]
        connections: bool,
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
    Ready { connections: bool },
    Ok,
    Counters(Counters),
    /// One page of the connection records, as it came (HS-111): judged by `crate::records::Collected`.
    Connections(serde_json::Value),
}

/// The questions asked of the proxy whose answers have not come, oldest first. The proxy
/// answers each line it is sent with one line, in order, so its next answer is the oldest
/// question's. A question that gave up (its time ran out) keeps its place, and its answer is
/// dropped when it comes: never taken for a later question's. An [`Answer`] is waited for
/// holding nothing, so a read's (`ask_counters`) slow answer holds up no other caller of the
/// proxy (HS-59: a network read holds up a policy's swap or an end no longer than its line's
/// write); `set_policy` waits for its own with the client held, and `shutdown` with it taken
/// out of the guest for good.
#[derive(Default)]
struct Asked {
    waiting: VecDeque<Place>,
    /// The proxy's stdout has ended: no answer is to come.
    ended: bool,
    /// Answers that came with no question waiting.
    unasked: usize,
    /// The last counters any answer gave: `None` while none has.
    last: Option<Counters>,
    /// When the last answer was handed to its question (given up or not).
    last_answer: Option<Instant>,
}

/// One question's place among the answers to come.
struct Place {
    tx: oneshot::Sender<Msg>,
    /// When it was asked.
    at: Instant,
}

/// What a new question finds of the ones before it ([`SILENCE_MAX`], [`UNANSWERED_MAX`]).
#[derive(Debug, PartialEq, Eq)]
enum Turn {
    Ask,
    /// Too many have given up unanswered: a read is not asked.
    Crowded,
    /// The proxy has owed an answer for [`SILENCE_MAX`] (or the bound given) and given none.
    Silent,
}

impl Asked {
    fn turn(&self, now: Instant, silence: Duration) -> Turn {
        let mut gave_up = self.waiting.iter().filter(|p| p.tx.is_closed());
        let Some(oldest) = gave_up.next() else {
            return Turn::Ask;
        };
        let owed_since = self.last_answer.map_or(oldest.at, |t| t.max(oldest.at));
        if now.saturating_duration_since(owed_since) >= silence {
            return Turn::Silent;
        }
        if 1 + gave_up.count() >= UNANSWERED_MAX {
            return Turn::Crowded;
        }
        Turn::Ask
    }
}

/// The answer to one question, waited for with no hold on the proxy.
pub struct Answer {
    rx: oneshot::Receiver<Msg>,
    what: &'static str,
    exited: watch::Receiver<Option<Option<ExitStatus>>>,
    /// When its question took its place.
    at: Instant,
}

impl Answer {
    async fn wait(self, limit: Duration) -> Result<Msg, ProxyError> {
        let Answer { mut rx, what, exited, .. } = self;
        match tokio::time::timeout(limit, &mut rx).await {
            Err(_) => Self::at_its_time(&mut rx, what, &exited),
            Ok(Err(_)) => Err(ProxyError::Gone(status_of(&exited))),
            Ok(Ok(m)) => Ok(m),
        }
    }

    /// Its time is out: an answer that came as the timer fired is taken all the same (the
    /// timer and the answer race), and only none is `TimedOut`.
    fn at_its_time(rx: &mut oneshot::Receiver<Msg>, what: &'static str, exited: &watch::Receiver<Option<Option<ExitStatus>>>) -> Result<Msg, ProxyError> {
        match rx.try_recv() {
            Ok(m) => Ok(m),
            Err(oneshot::error::TryRecvError::Closed) => Err(ProxyError::Gone(status_of(exited))),
            Err(oneshot::error::TryRecvError::Empty) => Err(ProxyError::TimedOut(what)),
        }
    }

    /// The answer waited for in its turn, behind the answers owed before it: [`REPLY_TIMEOUT`]
    /// from the later of its asking and the last answer handed to any question (so each answer
    /// ahead of it starts the time again, and a proxy that answers slowly is waited for), and
    /// never past `bound` from its asking.
    async fn wait_in_turn(self, asked: &Mutex<Asked>, bound: Duration) -> Result<Msg, ProxyError> {
        let Answer { mut rx, what, exited, at } = self;
        let last = at + bound;
        loop {
            let since = asked.lock().unwrap_or_else(|e| e.into_inner()).last_answer.map_or(at, |t| t.max(at));
            let until = (since + REPLY_TIMEOUT).min(last);
            if Instant::now() >= until {
                return Self::at_its_time(&mut rx, what, &exited);
            }
            match tokio::time::timeout_at(until.into(), &mut rx).await {
                // Its time ran out unless an answer ahead of it came meanwhile: asked again.
                Err(_) => continue,
                Ok(Err(_)) => return Err(ProxyError::Gone(status_of(&exited))),
                Ok(Ok(m)) => return Ok(m),
            }
        }
    }

    /// The counters a `counters` question was answered with, [`REPLY_TIMEOUT`] at most.
    pub async fn counters(self) -> Result<Counters, ProxyError> {
        match self.wait(REPLY_TIMEOUT).await? {
            Msg::Counters(c) => Ok(c),
            _ => Err(ProxyError::Bad("another answer than the counters")),
        }
    }
}

fn status_of(exited: &watch::Receiver<Option<Option<ExitStatus>>>) -> Option<ExitStatus> {
    match &*exited.borrow() {
        None => None,
        Some(s) => *s,
    }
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
    /// `--tls-name-check <off|log|enforce>`: the config's `tls_name_check`, always passed.
    pub tls_name_check: crate::config::TlsNameCheck,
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
    asked: Arc<Mutex<Asked>>,
    /// None while it runs; `Some(status)` once it has ended (`None` inside when the status is unknown).
    exited: watch::Receiver<Option<Option<ExitStatus>>>,
    pub stderr: Arc<StderrCounts>,
    /// [`SILENCE_MAX`], unless a test gave a shorter bound.
    silence: Duration,
    /// How long a policy swap waits for its `ok` at most, from its asking ([`SILENCE_MAX`],
    /// unless a test gave a shorter bound).
    swap_bound: Duration,
    /// The policy the proxy was last given, to give once more with the records' field.
    last_policy: Policy,
    /// What `ready` said of connection records (HS-111): `None` before it, then whether the
    /// proxy keeps them; a proxy that does not is never asked.
    records: Option<bool>,
    /// The recording was turned on (the line after `ready` confirmed): the shutdown drains
    /// the pages.
    recording: bool,
}

impl ProxyProcess {
    /// Starts the proxy with the first policy line, from the spawner's thread.
    pub async fn start(spawner: &Spawner, spec: ProxySpec, policy: &Policy) -> Result<ProxyProcess, ProxyError> {
        let ProxySpec { path, own, tls_name_check, uid, gid, listener, cgroup_procs } = spec;
        let mut cmd = Command::new(&path);
        for prefix in &own {
            cmd.arg("--own").arg(prefix);
        }
        cmd.arg("--tls-name-check").arg(tls_name_check.word());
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
        let asked = Arc::new(Mutex::new(Asked::default()));
        let stderr_counts = Arc::new(StderrCounts::default());
        tokio::spawn(drain_stderr(stderr, stderr_counts.clone()));
        tokio::spawn(read_stdout(stdout, asked.clone(), pidfd.clone()));
        let mut p = ProxyProcess { pid, pidfd, stdin: Some(stdin), asked, exited, stderr: stderr_counts, silence: SILENCE_MAX, swap_bound: SILENCE_MAX, last_policy: policy.clone(), records: None, recording: false };
        if let Err(e) = p.first_policy(policy).await {
            end_unstarted(pid, &p.pidfd, &mut p.exited).await;
            return Err(e);
        }
        Ok(p)
    }

    /// The start's policy, and `ready` awaited: what it says of connection records is kept.
    async fn first_policy(&mut self, policy: &Policy) -> Result<(), ProxyError> {
        let answer = self.ask(&PolicyLine { op: "policy", names: &policy.names, ports: &PORTS, any_name: policy.any_name, connections: false }, "ready", false).await?;
        match answer.wait(READY_TIMEOUT).await? {
            Msg::Ready { connections } => {
                self.records = Some(connections);
                Ok(())
            }
            _ => Err(ProxyError::Bad("another answer than ready")),
        }
    }

    /// Whether the proxy keeps connection records, as its `ready` said: `None` before `ready`.
    pub fn records(&self) -> Option<bool> {
        self.records
    }

    /// Whether the recording of connection attempts was turned on (HS-111): the shutdown
    /// drains the records then.
    pub fn recording(&self) -> bool {
        self.recording
    }

    /// Turns the recording of connection attempts on (HS-111): the policy once more, with the
    /// field, in the line after `ready`, `ok` awaited as a swap's is; a proxy that does not
    /// keep records (`records()` false) is never asked, and the answer is `Bad`. Called before
    /// the guest is spawned, so no attempt precedes the recording.
    pub async fn record_connections(&mut self) -> Result<(), ProxyError> {
        if self.records != Some(true) {
            return Err(ProxyError::Bad("the proxy keeps no connection records"));
        }
        if self.recording {
            return Ok(());
        }
        let policy = self.last_policy.clone();
        let asked = self.ask(&PolicyLine { op: "policy", names: &policy.names, ports: &PORTS, any_name: policy.any_name, connections: true }, "ok", false).await?;
        match asked.wait_in_turn(&self.asked, self.swap_bound).await {
            Ok(Msg::Ok) => {
                self.recording = true;
                Ok(())
            }
            Ok(_) => Err(ProxyError::Bad("another answer than ok")),
            Err(e) => Err(e),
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

    /// A question: its place among the answers to come taken first (so its answer can never
    /// come before it), then its line written. The answer is waited for apart, holding nothing.
    /// A read's question (`read`) is refused when [`UNANSWERED_MAX`] have given up unanswered;
    /// any question finds a proxy silent for [`SILENCE_MAX`] killed.
    async fn ask<T: Serialize>(&mut self, body: &T, what: &'static str, read: bool) -> Result<Answer, ProxyError> {
        let mut line = serde_json::to_vec(body).map_err(|_| ProxyError::Bad("a line that does not encode"))?;
        line.push(b'\n');
        if self.stdin.is_none() {
            return Err(ProxyError::Gone(None));
        }
        let (tx, rx) = oneshot::channel();
        let now = Instant::now();
        {
            let mut asked = self.asked.lock().unwrap_or_else(|e| e.into_inner());
            // An exited proxy is gone, whether or not its stdout's end has been read yet.
            if asked.ended || self.exited.borrow().is_some() {
                return Err(ProxyError::Gone(self.exit_status()));
            }
            match asked.turn(now, self.silence) {
                Turn::Ask => {}
                Turn::Crowded if !read => {}
                Turn::Crowded => return Err(ProxyError::TimedOut("its earlier questions")),
                Turn::Silent => {
                    // As at its stdout's end: every question waiting is answered at once, and
                    // none is asked again.
                    asked.ended = true;
                    asked.waiting.clear();
                    drop(asked);
                    tracing::error!(silence_secs = self.silence.as_secs(), "the proxy has answered nothing for its bound with an answer owed: killed, and its guest with it");
                    let _ = self.pidfd.kill();
                    return Err(ProxyError::TimedOut("its earlier questions"));
                }
            }
            asked.waiting.push_back(Place { tx, at: now });
        }
        // A line not written whole takes stdin with it (`send_line`): nothing is asked of this
        // proxy again, so the place it leaves can be taken by no other question's answer.
        self.send_line(line).await?;
        Ok(Answer { rx, what, exited: self.exited.clone(), at: now })
    }

    /// Swaps the policy; `ok` is awaited in its turn ([`Answer::wait_in_turn`]): 5 s from the
    /// later of its asking and the last answer the proxy gave, so a slow proxy's answers to the
    /// questions ahead of it each start the time again, and [`SILENCE_MAX`] from its asking at
    /// most. A swap whose outcome is unknown (its line not written whole, no `ok` in that
    /// time, another answer, the proxy gone) fails closed: the proxy is killed through its
    /// pidfd, and its guest with it ([`end_the_guest_with_its_proxy`]), rather than let the
    /// guest run on names it may no longer hold. The error is the swap's own.
    pub async fn set_policy(&mut self, policy: &Policy) -> Result<(), ProxyError> {
        self.last_policy = policy.clone();
        let swapped = match self.ask(&PolicyLine { op: "policy", names: &policy.names, ports: &PORTS, any_name: policy.any_name, connections: false }, "ok", false).await {
            Ok(answer) => match answer.wait_in_turn(&self.asked, self.swap_bound).await {
                Ok(Msg::Ok) => Ok(()),
                Ok(_) => Err(ProxyError::Bad("another answer than ok")),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        };
        if let Err(e) = &swapped {
            // As at its stdout's end: every question waiting is answered at once, and none is
            // asked again.
            {
                let mut asked = self.asked.lock().unwrap_or_else(|e| e.into_inner());
                asked.ended = true;
                asked.waiting.clear();
            }
            tracing::error!(error = %e, pid = self.pid, "a policy swap the proxy did not confirm: the proxy is killed, and its guest with it");
            let _ = self.pidfd.kill();
        }
        swapped
    }

    /// Asks for the counters: their answer, to be waited for with no hold on the proxy.
    pub async fn ask_counters(&mut self) -> Result<Answer, ProxyError> {
        self.ask(&Op { op: "counters" }, "counters", true).await
    }

    /// The counters now.
    pub async fn counters(&mut self) -> Result<Counters, ProxyError> {
        self.ask_counters().await?.counters().await
    }

    /// The last counters the proxy gave, to any question: `None` if it never gave any.
    pub fn last_counters(&self) -> Option<Counters> {
        self.asked.lock().unwrap_or_else(|e| e.into_inner()).last.clone()
    }

    /// `shutdown`: the last counters, then the exit. After this the proxy is gone, whatever it did.
    pub async fn shutdown(self) -> Option<Counters> {
        self.shutdown_checked().await.0
    }

    /// `shutdown`: returns `(last_counters, exited)`. `exited == false` means the proxy survived `SIGKILL`.
    /// The counters are its answer to the shutdown, or, from a proxy that gives none, the last it
    /// gave (real counts, which may miss its last moments); `None` from one that never gave any.
    pub async fn shutdown_checked(self) -> (Option<Counters>, bool) {
        let s = self.shutdown_collecting().await;
        (s.counters, s.exited)
    }

    /// `shutdown`, then (HS-111, with the recording on) the proxy's `connections` pages,
    /// drained into one bounded copy before stdin's end: after `shutdown` the proxy answers
    /// them until the runner lets go, and exits then; so the wait for its exit starts after
    /// the last page. A page that does not come, or is not whole, leaves the set lost (the
    /// session is `on`, and says so), never a complete empty record.
    pub async fn shutdown_collecting(mut self) -> Shutdown {
        let mut collected = if self.recording { crate::records::Collected::on() } else { crate::records::Collected::off() };
        match self.ask(&Op { op: "shutdown" }, "counters", false).await {
            Err(e) => tracing::warn!(error = %e, pid = self.pid, "the proxy's shutdown was not written"),
            Ok(answer) => match answer.wait(REPLY_TIMEOUT).await {
                Ok(Msg::Counters(_)) => {} // kept as the last counters as it came
                Ok(_) => tracing::warn!(pid = self.pid, "the proxy answered shutdown with something else"),
                Err(e) => tracing::warn!(error = %e, pid = self.pid, "the proxy gave no last counters"),
            },
        }
        if self.recording {
            self.drain_records(&mut collected).await;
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
        Shutdown { counters: self.last_counters(), exited, status, connections: collected }
    }

    /// The `connections` pages until one says `more: false` (at most [`PAGES_MAX`], so a proxy
    /// that always says more is not waited on for good), each answered within [`REPLY_TIMEOUT`].
    async fn drain_records(&mut self, collected: &mut crate::records::Collected) {
        for _ in 0..PAGES_MAX {
            let answer = match self.ask(&Op { op: "connections" }, "connections", false).await {
                Ok(answer) => answer,
                Err(e) => {
                    tracing::warn!(error = %e, pid = self.pid, "the proxy's records were not asked");
                    collected.fail();
                    return;
                }
            };
            match answer.wait(REPLY_TIMEOUT).await {
                Ok(Msg::Connections(page)) => {
                    collected.merge(&page);
                    if page["more"] != serde_json::Value::Bool(true) {
                        collected.finish();
                        return;
                    }
                }
                Ok(_) => {
                    tracing::warn!(pid = self.pid, "the proxy answered connections with something else");
                    collected.fail();
                    return;
                }
                Err(e) => {
                    tracing::warn!(error = %e, pid = self.pid, "the proxy gave no page of its records");
                    collected.fail();
                    return;
                }
            }
        }
        tracing::warn!(pid = self.pid, pages = PAGES_MAX, "the proxy's records did not end");
        collected.fail();
    }

    pub fn exit_status(&self) -> Option<ExitStatus> {
        status_of(&self.exited)
    }

    /// The tests' way to a shorter bound than [`SILENCE_MAX`].
    pub fn silence_after(&mut self, bound: Duration) {
        self.silence = bound;
    }

    /// The tests' way to a shorter bound than [`SILENCE_MAX`] on a policy swap's wait.
    pub fn swap_within(&mut self, bound: Duration) {
        self.swap_bound = bound;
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

/// What a proxy's shutdown came to: its last counters, whether it exited (`false`: it survived
/// `SIGKILL`), its status when it has one, and its connection records (HS-111).
#[derive(Debug)]
pub struct Shutdown {
    pub counters: Option<Counters>,
    pub exited: bool,
    pub status: Option<ExitStatus>,
    pub connections: crate::records::Collected,
}

/// The most `connections` pages one shutdown drains: 4096 records fill a few, each under the
/// line's bound; a proxy that says `more` past this is not waited on for good.
pub const PAGES_MAX: usize = 64;

/// The most one line of the proxy's may hold. Its counters carry up to 257 names (256 and
/// `"(others)"`) of up to 253 bytes, each with every word at its largest: about 203 KiB (a
/// test below builds it). An answer is held only by the question it answers (and the last
/// counters), so a proxy holds a line's worth of the runner's for each question waiting.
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

/// The proxy's stdout, each answer handed to the oldest question waiting ([`Asked`]). The answer
/// past [`QUEUE_MAX`] that came with no question waiting, or the [`UNKNOWN_MAX`]th line that is
/// none of the proxy's answers, kills the proxy (through its pidfd) and stops the reading; its
/// guest ends with it ([`end_the_guest_with_its_proxy`]). At its end, stdout's or a kill's,
/// every question still waiting is answered `Gone` at once.
async fn read_stdout(stdout: ChildStdout, asked: Arc<Mutex<Asked>>, pidfd: Arc<Pidfd>) {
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
                    break;
                }
                continue;
            }
            Ok(Some(Some(line))) => line,
            Err(_) => break,
        };
        let text: String = String::from_utf8_lossy(&line).trim().to_string();
        // A page of the connection records (HS-111) is judged as untyped values by the
        // collector; here its two needed fields say it is one.
        let msg = match serde_json::from_str::<Value>(&text) {
            Ok(v) if v.get("connections").is_some_and(Value::is_array) && v.get("more").is_some_and(Value::is_boolean) => Some(Msg::Connections(v)),
            _ => match serde_json::from_str::<Inbound>(&text) {
            Ok(Inbound::Ready { ready: true, connections }) => Some(Msg::Ready { connections }),
            Ok(Inbound::Ok { ok: true }) => Some(Msg::Ok),
            Ok(Inbound::Counters { mut counters }) => {
                counters.keep_names_alone();
                asked.lock().unwrap_or_else(|e| e.into_inner()).last = Some(counters.clone());
                Some(Msg::Counters(counters))
            }
            Ok(_) | Err(_) => {
                // A line that is none of the three: counted, never logged (it is the proxy's, not ours).
                tracing::warn!(bytes = line.len(), "the proxy wrote a line the runner does not know");
                unknown += 1;
                if unknown >= UNKNOWN_MAX {
                    flooded("lines it does not speak");
                    break;
                }
                None
            }
            },
        };
        if let Some(m) = msg {
            let mut a = asked.lock().unwrap_or_else(|e| e.into_inner());
            match a.waiting.pop_front() {
                // A question that gave up has dropped its end: its late answer goes with it.
                Some(place) => {
                    a.last_answer = Some(Instant::now());
                    let _ = place.tx.send(m);
                }
                None => {
                    a.unasked += 1;
                    if a.unasked > QUEUE_MAX {
                        drop(a);
                        flooded("answers nobody asked for");
                        break;
                    }
                }
            }
        }
    }
    // The end of stdout, or of its reading (a kill above): no answer is to come, to a question
    // waiting or to one asked later.
    let mut a = asked.lock().unwrap_or_else(|e| e.into_inner());
    a.ended = true;
    a.waiting.clear();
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

    /// A place at `at`; given up (its receiver dropped) unless `live`.
    fn place(at: Instant, live: bool) -> (Place, Option<oneshot::Receiver<Msg>>) {
        let (tx, rx) = oneshot::channel();
        (Place { tx, at }, live.then_some(rx))
    }

    #[test]
    fn a_proxy_is_silent_only_when_it_has_answered_nothing_for_the_bound_with_an_answer_owed() {
        let t0 = Instant::now();
        let s = Duration::from_secs(30);
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let mut a = Asked::default();
        assert_eq!(a.turn(at(100), s), Turn::Ask, "nothing owed");
        // A question still waiting is not one that gave up, however old.
        let (p, _rx) = place(t0, true);
        a.waiting.push_back(p);
        assert_eq!(a.turn(at(100), s), Turn::Ask);
        // One that gave up, asked at 10: owed from then.
        let (p, _) = place(at(10), false);
        a.waiting.push_back(p);
        assert_eq!(a.turn(at(39), s), Turn::Ask);
        assert_eq!(a.turn(at(40), s), Turn::Silent);
        // An answer at 30 (to an older question) starts the time again: a slow proxy.
        a.last_answer = Some(at(30));
        assert_eq!(a.turn(at(59), s), Turn::Ask);
        assert_eq!(a.turn(at(60), s), Turn::Silent, "and then nothing for 30 s");
        // An answer before the question was asked counts from the question.
        a.last_answer = Some(at(5));
        assert_eq!((a.turn(at(39), s), a.turn(at(40), s)), (Turn::Ask, Turn::Silent));
    }

    #[test]
    fn too_many_given_up_crowd_out_a_read_but_never_make_a_proxy_silent() {
        let t0 = Instant::now();
        let mut a = Asked { last_answer: Some(t0), ..Default::default() };
        for _ in 0..UNANSWERED_MAX - 1 {
            a.waiting.push_back(place(t0, false).0);
        }
        assert_eq!(a.turn(t0, SILENCE_MAX), Turn::Ask);
        a.waiting.push_back(place(t0, false).0);
        assert_eq!(a.turn(t0, SILENCE_MAX), Turn::Crowded);
    }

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
        const WORDS: [&str; 19] = [
            "greeting", "command", "address_type", "bad_name", "not_allowed", "port", "no_answer", "lookup_timeout",
            "address_rule", "refused", "unreachable", "handshake_timeout", "policy_changed", "bad_frame", "cap",
            "tls_name", "tls_no_name", "tls_ech", "not_tls",
        ];
        let label = "a".repeat(63);
        let some = |words: &[&str], n: u64| words.iter().map(|w| (w.to_string(), n)).collect::<BTreeMap<_, _>>();
        // A proxy that `enforce`s counts the name check's four as refusals (19 words), one that
        // `log`s as warnings (15 and 4), never both.
        for (refused, warned) in [(&WORDS[..], &WORDS[..0]), (&WORDS[..15], &WORDS[15..])] {
            let counts = || NameCounts { granted: u64::MAX, refused: some(refused, u64::MAX), warned: some(warned, u64::MAX) };
            let mut names: BTreeMap<String, NameCounts> = (0..256)
                .map(|i| {
                    let name = format!("{i:03}{}.{label}.{label}.{}", &label[3..], &label[2..]);
                    assert_eq!(name.len(), 253);
                    (name, counts())
                })
                .collect();
            names.insert("(others)".into(), counts());
            assert_eq!(names.len(), 257);
            assert!(names.keys().all(|n| n.len() <= 253));
            let c = Counters { tunnels_open: u64::MAX, granted: u64::MAX, refused: some(refused, u64::MAX), warned: some(warned, u64::MAX), egress_bytes: u64::MAX, ingress_bytes: u64::MAX, names };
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
    }

    /// What a proxy that was taken over might put where names go: only hostnames as the proxy
    /// counts them, and `(others)`, reach the record and the audit, 257 at most.
    #[test]
    fn counters_keep_names_alone() {
        let one = |word: &str| NameCounts { granted: 1, refused: BTreeMap::from([(word.to_string(), 1)]), warned: Default::default() };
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
        c.names.insert("example.com".into(), NameCounts { granted: 0, refused: BTreeMap::from([("address_rule".to_string(), 2), ("Not a word".to_string(), 1), (String::new(), 1), ("x".repeat(33), 1)]), warned: Default::default() });
        c.keep_names_alone();
        assert_eq!(c.names["example.com"].refused, BTreeMap::from([("address_rule".to_string(), 2)]));
        // `warned` holds the name check's four words and no other, a refusal word included.
        c.names.get_mut("example.com").unwrap().warned = BTreeMap::from([("not_allowed".to_string(), u64::MAX), ("tls_name".to_string(), 2), ("made_up".to_string(), 1)]);
        c.warned = BTreeMap::from([("port".to_string(), 1), ("not_tls".to_string(), 3)]);
        c.keep_names_alone();
        assert_eq!(c.names["example.com"].warned, BTreeMap::from([("tls_name".to_string(), 2)]));
        assert_eq!(c.warned, BTreeMap::from([("not_tls".to_string(), 3)]));
        // Never more than a proxy's 256 and `(others)`.
        for i in 0..400 {
            c.names.insert(format!("n{i}.example.com"), NameCounts::default());
        }
        c.keep_names_alone();
        assert_eq!(c.names.len(), NAMES_MAX);
        assert!(c.names.contains_key("(others)"));
    }
}
