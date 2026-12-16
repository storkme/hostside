//! Per-guest `hostside-gateway-front` process management and persistent capability
//! service slot registration (`register.sock`, `R-9`, `H-11`, `H-12`).
//!
//! Like `proxy.rs`, `hostside-runner` links nothing of `hostside-gateway-front` (`H-8`): it
//! launches the binary with `fd 3 = v.sock_1081`, `--front <cap_front_sock>`,
//! `cap_uid`, and `cap_fronts/<id>` cgroup, and speaks JSON-lines over
//! stdin/stdout (`ready`, `revoke`, `counters`, `shutdown`).
//!
//! `CapRegistry` maintains a persistent Unix connection to `cap_register_sock`,
//! re-syncing all active slots on initial connect or capability-service
//! restart, registering slots (`set`) before `hostside-gateway-front` starts, bumping
//! `generation` on live `PUT /v1/vms/{id}/grants`, and clearing slots (`clear`)
//! unconditionally in `end()` (returning per-capability `{granted, refused}`
//! counters for `last_end.usage.caps`). A `set` the gateway refuses for one
//! grant comes back as `SetError::Grant`, the grant and its closed word, for
//! the runtime to answer a create with (`error::ApiError::grant_refused`).

use std::collections::BTreeMap;
use std::ffi::CString;
use std::io;
use std::os::unix::io::RawFd;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::UnixStream;
use tokio::process::{ChildStderr, ChildStdin, ChildStdout};
use tokio::sync::{mpsc, oneshot, watch};

use crate::linux::{Pidfd, ProxyDrop};
use crate::meta::CapCounts;
use crate::proxy::{
    drain_stderr, end_unstarted, read_line_bounded, StderrCounts, EXIT_TIMEOUT, QUEUE_MAX,
    READY_TIMEOUT, REPLY_TIMEOUT, UNKNOWN_MAX,
};
use crate::spawner::Spawner;

pub(crate) const REG_REPLY_TIMEOUT: Duration = Duration::from_secs(5);
const REG_RECONNECT_INTERVAL: Duration = Duration::from_millis(100);
const CAP_NAMES_MAX: usize = 256;

#[derive(Serialize)]
struct Op<'a> {
    op: &'a str,
}

/// Transport-level counters emitted by `hostside-gateway-front` (`G-9`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapFrontCounters {
    #[serde(default)]
    pub tunnels_open: u64,
    #[serde(default)]
    pub requests: u64,
    #[serde(default)]
    pub egress_bytes: u64,
    #[serde(default)]
    pub ingress_bytes: u64,
    #[serde(default)]
    pub bad_frame: u64,
    #[serde(default)]
    pub bad_http: u64,
    #[serde(default)]
    pub upstream_err: u64,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Inbound {
    Ready { ready: bool },
    Ok { ok: bool },
    Counters { counters: CapFrontCounters },
}

#[derive(Debug)]
pub enum CapFrontError {
    Spawn(io::Error),
    Io(io::Error),
    Gone(Option<ExitStatus>),
    TimedOut(&'static str),
    Bad(&'static str),
}

impl std::fmt::Display for CapFrontError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CapFrontError::Spawn(e) => write!(f, "hostside-gateway-front did not start: {e}"),
            CapFrontError::Io(e) => write!(f, "hostside-gateway-front control channel: {e}"),
            CapFrontError::Gone(Some(s)) => write!(f, "hostside-gateway-front is gone ({s})"),
            CapFrontError::Gone(None) => f.write_str("hostside-gateway-front is gone"),
            CapFrontError::TimedOut(w) => write!(f, "hostside-gateway-front did not answer {w} in time"),
            CapFrontError::Bad(w) => write!(f, "hostside-gateway-front answer: {w}"),
        }
    }
}

impl From<io::Error> for CapFrontError {
    fn from(e: io::Error) -> Self {
        CapFrontError::Io(e)
    }
}

enum Msg {
    Ready,
    Ok,
    Counters(CapFrontCounters),
    Gone,
}

#[derive(Clone)]
pub struct CapFrontSpec {
    pub path: PathBuf,
    pub front_sock: PathBuf,
    pub uid: u32,
    pub gid: u32,
    pub listener: RawFd,
    pub cgroup_procs: CString,
}

pub struct CapFrontProcess {
    pid: u32,
    pidfd: Arc<Pidfd>,
    stdin: Option<ChildStdin>,
    rx: mpsc::Receiver<Msg>,
    last: CapFrontCounters,
    exited: watch::Receiver<Option<Option<ExitStatus>>>,
    pub stderr: Arc<StderrCounts>,
}

impl CapFrontProcess {
    pub async fn start(spawner: &Spawner, spec: CapFrontSpec) -> Result<CapFrontProcess, CapFrontError> {
        let CapFrontSpec { path, front_sock, uid, gid, listener, cgroup_procs } = spec;
        let mut cmd = Command::new(&path);
        cmd.arg("--front").arg(&front_sock);
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        // No environment: nothing of the runner's own reaches the front.
        cmd.env_clear();
        let nofile = crate::linux::nofile_for_child().map_err(CapFrontError::Spawn)?;
        let drop = ProxyDrop {
            uid,
            gid,
            fd3: listener,
            cgroup_procs,
            parent_pid: spawner.parent_pid(),
            cap_last_cap: crate::linux::cap_last_cap(),
            nofile,
        };
        // Safety: async-signal-safe syscalls alone in pre_exec.
        unsafe {
            cmd.pre_exec(move || drop.apply());
        }
        let mut child = spawner.spawn(cmd).await.map_err(CapFrontError::Spawn)?;
        let pid = child.id();
        let pidfd = match Pidfd::open(pid) {
            Ok(p) => Arc::new(p),
            Err(e) => {
                crate::spawner::kill_and_reap(&mut child);
                return Err(CapFrontError::Spawn(e));
            }
        };
        let stdin = child.stdin.take().expect("stdin is piped");
        let stdout = child.stdout.take().expect("stdout is piped");
        let stderr = child.stderr.take().expect("stderr is piped");
        let mut exited = crate::spawner::wait_in_thread(format!("hostside-gateway-front-wait-{pid}"), child)
            .map_err(|(e, _)| CapFrontError::Spawn(e))?;
        let streams = (|| -> io::Result<(ChildStdin, ChildStdout, ChildStderr)> {
            Ok((
                ChildStdin::from_std(stdin)?,
                ChildStdout::from_std(stdout)?,
                ChildStderr::from_std(stderr)?,
            ))
        })();
        let (stdin, stdout, stderr) = match streams {
            Ok(s) => s,
            Err(e) => {
                end_unstarted(pid, &pidfd, &mut exited).await;
                return Err(CapFrontError::Io(e));
            }
        };
        let (tx, rx) = mpsc::channel(QUEUE_MAX);
        let stderr_counts = Arc::new(StderrCounts::default());
        tokio::spawn(drain_stderr(stderr, stderr_counts.clone()));
        tokio::spawn(read_stdout(stdout, tx, pidfd.clone()));
        let mut p = CapFrontProcess {
            pid,
            pidfd,
            stdin: Some(stdin),
            rx,
            last: CapFrontCounters::default(),
            exited,
            stderr: stderr_counts,
        };
        if let Err(e) = p.await_ready().await {
            end_unstarted(pid, &p.pidfd, &mut p.exited).await;
            return Err(e);
        }
        Ok(p)
    }

    async fn await_ready(&mut self) -> Result<(), CapFrontError> {
        match self.expect("ready", READY_TIMEOUT).await? {
            Msg::Ready => Ok(()),
            _ => Err(CapFrontError::Bad("another answer than ready")),
        }
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn exit_watch(&self) -> watch::Receiver<Option<Option<ExitStatus>>> {
        self.exited.clone()
    }

    async fn send_line(&mut self, line: Vec<u8>) -> Result<(), CapFrontError> {
        let mut stdin = self.stdin.take().ok_or(CapFrontError::Gone(None))?;
        let written = tokio::time::timeout(REPLY_TIMEOUT, stdin.write_all(&line)).await;
        match written {
            Ok(Ok(())) => {
                self.stdin = Some(stdin);
                Ok(())
            }
            Ok(Err(e)) => Err(CapFrontError::Io(e)),
            Err(_) => Err(CapFrontError::TimedOut("the writing of a line")),
        }
    }

    async fn send_op<T: Serialize>(&mut self, body: &T) -> Result<(), CapFrontError> {
        while let Ok(m) = self.rx.try_recv() {
            if !matches!(m, Msg::Gone) {
                tracing::debug!(pid = self.pid, "a late answer of hostside-gateway-front dropped");
            }
        }
        let mut line = serde_json::to_vec(body).map_err(|_| CapFrontError::Bad("a line that does not encode"))?;
        line.push(b'\n');
        self.send_line(line).await
    }

    async fn expect(&mut self, what: &'static str, limit: Duration) -> Result<Msg, CapFrontError> {
        let msg = match tokio::time::timeout(limit, self.rx.recv()).await {
            Err(_) => return Err(CapFrontError::TimedOut(what)),
            Ok(None) => Msg::Gone,
            Ok(Some(m)) => m,
        };
        match msg {
            Msg::Gone => Err(CapFrontError::Gone(self.exit_status())),
            m => Ok(m),
        }
    }

    pub fn exit_status(&self) -> Option<ExitStatus> {
        match &*self.exited.borrow() {
            None => None,
            Some(s) => *s,
        }
    }

    /// Aborts all active guest tunnels (`TUNNEL_RST`) and in-flight upstream requests.
    pub async fn revoke(&mut self) -> Result<(), CapFrontError> {
        self.send_op(&Op { op: "revoke" }).await?;
        match self.expect("ok", REPLY_TIMEOUT).await? {
            Msg::Ok => Ok(()),
            _ => Err(CapFrontError::Bad("another answer than ok")),
        }
    }

    pub async fn counters(&mut self) -> Result<CapFrontCounters, CapFrontError> {
        self.send_op(&Op { op: "counters" }).await?;
        match self.expect("counters", REPLY_TIMEOUT).await? {
            Msg::Counters(c) => {
                self.last = c.clone();
                Ok(c)
            }
            _ => Err(CapFrontError::Bad("another answer than counters")),
        }
    }

    /// Shuts down `hostside-gateway-front` and returns `(last_counters, exited)`.
    /// `exited == false` means the child survived `SIGKILL` and its slot must stay quarantined.
    pub async fn shutdown(mut self) -> (CapFrontCounters, bool) {
        let last = match self.send_op(&Op { op: "shutdown" }).await {
            Err(e) => {
                tracing::warn!(error = %e, pid = self.pid, "hostside-gateway-front shutdown was not written");
                None
            }
            Ok(()) => match self.expect("counters", REPLY_TIMEOUT).await {
                Ok(Msg::Counters(c)) => Some(c),
                Ok(_) => {
                    tracing::warn!(pid = self.pid, "hostside-gateway-front answered shutdown with something else");
                    None
                }
                Err(e) => {
                    tracing::warn!(error = %e, pid = self.pid, "hostside-gateway-front gave no last counters");
                    None
                }
            },
        };
        if let Some(c) = &last {
            self.last = c.clone();
        }
        self.stdin = None;
        let first: Option<Option<ExitStatus>> =
            match tokio::time::timeout(EXIT_TIMEOUT, self.exited.wait_for(|s| s.is_some())).await {
                Ok(Ok(s)) => *s,
                _ => None,
            };
        let (status, exited) = match first {
            Some(s) => (s, true),
            None => {
                tracing::warn!(pid = self.pid, "hostside-gateway-front did not exit after shutdown: SIGKILL");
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
            "hostside-gateway-front exited"
        );
        (self.last.clone(), exited)
    }
}

impl Drop for CapFrontProcess {
    fn drop(&mut self) {
        self.stdin = None;
    }
}

async fn read_stdout(stdout: ChildStdout, tx: mpsc::Sender<Msg>, pidfd: Arc<Pidfd>) {
    let mut reader = BufReader::new(stdout);
    let mut unknown = 0u32;
    let flooded = |why: &'static str| {
        tracing::error!(why, "hostside-gateway-front wrote what nobody asked for: killed, and its guest with it");
        let _ = pidfd.kill();
    };
    loop {
        let line = match read_line_bounded(&mut reader).await {
            Ok(None) => break,
            Ok(Some(None)) => {
                tracing::warn!("hostside-gateway-front wrote a line over 256 KiB: dropped");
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
        let text = String::from_utf8_lossy(&line).trim().to_string();
        let msg = match serde_json::from_str::<Inbound>(&text) {
            Ok(Inbound::Ready { ready: true }) => Some(Msg::Ready),
            Ok(Inbound::Ok { ok: true }) => Some(Msg::Ok),
            Ok(Inbound::Counters { counters }) => Some(Msg::Counters(counters)),
            Ok(_) | Err(_) => {
                tracing::warn!(bytes = line.len(), "hostside-gateway-front wrote a line the runner does not know");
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
    let _ = tx.try_send(Msg::Gone);
}

/// A guest does not outlive its `hostside-gateway-front`: if `hostside-gateway-front` dies while the guest runs,
/// kill the guest so it cannot hold a broken or orphaned capability pipe.
pub fn end_the_guest_with_its_cap_front(
    mut cap_exit: watch::Receiver<Option<Option<ExitStatus>>>,
    mut guest_exit: watch::Receiver<Option<Option<ExitStatus>>>,
    guest: Arc<Pidfd>,
) -> tokio::task::JoinHandle<()> {
    let guest_now = guest_exit.clone();
    tokio::spawn(async move {
        tokio::select! {
            _ = cap_exit.wait_for(|s| s.is_some()) => {
                if guest_now.borrow().is_none() {
                    tracing::error!("the guest's hostside-gateway-front ended while the guest ran: the guest is killed");
                    let _ = guest.kill();
                }
            }
            _ = guest_exit.wait_for(|s| s.is_some()) => {}
        }
    })
}

// ------------------------------------------------------------------ slot registration

/// Maximum length in bytes for each `Principal` field (`client`, `sandbox`, `session`).
pub const PRINCIPAL_FIELD_MAX: usize = 128;

/// Returns `true` if `s` is non-empty, at most [`PRINCIPAL_FIELD_MAX`] bytes, and printable
/// non-whitespace ASCII (excluding CR/LF/control chars since fields become HTTP headers).
pub fn valid_principal_field(s: &str) -> bool {
    !s.is_empty() && s.len() <= PRINCIPAL_FIELD_MAX && s.bytes().all(|b| b.is_ascii_graphic())
}

/// Stamped out-of-band principal for a sandbox session (`P-13`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Principal {
    // compat(HS-86): `agent` is the old key, from a peer daemon not yet redeployed.
    #[serde(alias = "agent")]
    pub client: String,
    pub sandbox: String,
    pub session: String,
    /// The sandbox's client is trusted (proposal 0014, `R-77`): the gateway holds its
    /// grants to no default daily count. Passed on as the broker gave it; never
    /// sent as `false`, so an old gateway sees a principal it knows. An absent key
    /// reads `false`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub trusted: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl Principal {
    /// Validates all fields of the principal (`F-22`).
    pub fn is_valid(&self) -> bool {
        valid_principal_field(&self.client)
            && valid_principal_field(&self.sandbox)
            && valid_principal_field(&self.session)
    }
}

#[derive(Clone, Debug, Serialize)]
struct SlotReg {
    slot: u16,
    uid: u32,
    generation: u64,
    principal: Principal,
    grants: serde_json::Value,
}

enum RegCmd {
    Set {
        slot: u16,
        uid: u32,
        principal: Principal,
        grants: serde_json::Value,
        reply: oneshot::Sender<Result<u64, SetError>>,
    },
    Clear {
        slot: u16,
        reply: oneshot::Sender<(BTreeMap<String, CapCounts>, bool)>,
    },
    Counts {
        slot: u16,
        reply: oneshot::Sender<Option<BTreeMap<String, CapCounts>>>,
    },
}

/// Persistent registration client for `/run/hostside-gateway/register.sock`.
///
/// Protocol contract (`F-10` / `Q-3`): the capability service must scope its EOF wipe
/// to the specific `register.sock` connection that registered those slots, so that
/// closing an old connection after a new connection's `sync` never wipes the newer
/// connection's slots.
pub struct CapRegistry {
    register_sock: PathBuf,
    service_uid: Option<u32>,
    cmd_tx: mpsc::Sender<RegCmd>,
    rx_init: Mutex<Option<mpsc::Receiver<RegCmd>>>,
    started: OnceLock<()>,
}

impl CapRegistry {
    pub fn new(register_sock: PathBuf, service_uid: Option<u32>) -> Arc<Self> {
        let (cmd_tx, cmd_rx) = mpsc::channel(64);
        let reg = Arc::new(CapRegistry {
            register_sock,
            service_uid,
            cmd_tx,
            rx_init: Mutex::new(Some(cmd_rx)),
            started: OnceLock::new(),
        });
        if tokio::runtime::Handle::try_current().is_ok() {
            reg.ensure_started();
        }
        reg
    }

    fn ensure_started(&self) {
        if self.started.set(()).is_ok() {
            if let Some(rx) = self.rx_init.lock().unwrap().take() {
                tokio::spawn(run_registry(self.register_sock.clone(), self.service_uid, rx));
            }
        }
    }

    /// Registers or updates active grants for `slot`, bumping `generation`.
    /// A grant the gateway refused comes back as [`SetError::Grant`], named
    /// with its closed word; anything else is [`SetError::Other`].
    pub async fn set(
        &self,
        slot: u16,
        uid: u32,
        principal: Principal,
        grants: serde_json::Value,
    ) -> Result<u64, SetError> {
        if !principal.is_valid() {
            return Err(SetError::Other("invalid principal".to_string()));
        }
        self.ensure_started();
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(RegCmd::Set { slot, uid, principal, grants, reply: tx })
            .await
            .map_err(|_| SetError::Other("capability registry stopped".to_string()))?;
        rx.await.map_err(|_| SetError::Other("capability registry dropped reply".to_string()))?
    }

    /// Unconditionally clears `slot` from the active set and notifies the capability service,
    /// returning `(caps, acked)` where `acked` is `true` only if the service acknowledged `clear`.
    pub async fn clear_status(&self, slot: u16) -> (BTreeMap<String, CapCounts>, bool) {
        self.ensure_started();
        let (tx, rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(RegCmd::Clear { slot, reply: tx })
            .await
            .is_err()
        {
            return (BTreeMap::new(), false);
        }
        rx.await.unwrap_or_else(|_| (BTreeMap::new(), false))
    }

    /// Unconditionally clears `slot` from the active set and notifies the capability service,
    /// returning per-capability counters (or empty map if the capability service is unreachable).
    pub async fn clear(&self, slot: u16) -> BTreeMap<String, CapCounts> {
        self.clear_status(slot).await.0
    }

    /// The per-capability counters of `slot` so far, as `clear` would return them, the slot
    /// left registered (HS-59: a running session's counts, for its own client). `None` when the
    /// service did not give them: unreachable, or one from before the `counts` op. A slot this
    /// runner has not registered has none.
    pub async fn counts(&self, slot: u16) -> Option<BTreeMap<String, CapCounts>> {
        self.ensure_started();
        let (tx, rx) = oneshot::channel();
        self.cmd_tx.send(RegCmd::Counts { slot, reply: tx }).await.ok()?;
        rx.await.ok().flatten()
    }
}

struct RegConn {
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
}

impl RegConn {
    async fn connect(path: &PathBuf, expected_uid: Option<u32>) -> io::Result<Self> {
        let stream = tokio::time::timeout(REG_REPLY_TIMEOUT, UnixStream::connect(path))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "register.sock connect timed out"))??;
        if let Some(expected) = expected_uid {
            let cred = stream.peer_cred()?;
            if cred.uid() != expected {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "register.sock peer uid {} does not match expected {expected}",
                        cred.uid()
                    ),
                ));
            }
        }
        let (r, w) = stream.into_split();
        Ok(RegConn { reader: BufReader::new(r), writer: w })
    }

    async fn roundtrip(&mut self, msg: &serde_json::Value) -> io::Result<serde_json::Value> {
        let mut line = serde_json::to_vec(msg)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        line.push(b'\n');
        tokio::time::timeout(REG_REPLY_TIMEOUT, async {
            self.writer.write_all(&line).await?;
            self.writer.flush().await?;
            let line_bytes = match read_line_bounded(&mut self.reader).await? {
                None => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "register.sock EOF")),
                Some(None) => return Err(io::Error::new(io::ErrorKind::InvalidData, "register.sock reply exceeds 256 KiB")),
                Some(Some(bytes)) => bytes,
            };
            serde_json::from_slice::<serde_json::Value>(&line_bytes)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "register.sock reply timed out"))?
    }
}

async fn connect_and_sync(
    path: &PathBuf,
    service_uid: Option<u32>,
    active: &BTreeMap<u16, SlotReg>,
) -> Result<RegConn, SetError> {
    let mut conn = RegConn::connect(path, service_uid)
        .await
        .map_err(|e| SetError::Other(format!("register.sock connect {}: {e}", path.display())))?;
    let slots: Vec<&SlotReg> = active.values().collect();
    let reply = conn
        .roundtrip(&serde_json::json!({ "op": "sync", "slots": slots }))
        .await
        .map_err(|e| SetError::Other(format!("register.sock sync: {e}")))?;
    check_ok(&reply)?;
    Ok(conn)
}

/// The gateway's reason for a refusal, cut to its last word, as the gateway
/// logs it itself (`register.rs`: closed, and no name with it). A word that
/// is not `[a-z0-9_]` of at most 40 bytes is just `refused`: what the
/// gateway put there is not ours to journal.
fn refusal_word(reason: &str) -> &str {
    let w = reason.rsplit(' ').next().unwrap_or("");
    let plain = !w.is_empty() && w.len() <= 40 && w.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if plain {
        w
    } else {
        "refused"
    }
}

/// The gateway's closed words for a refused grant (`GrantError`, in
/// crates/cap-gateway/src/config.rs): what its `set` answer ends with. The
/// runner has no dependency on the gateway: a copy, pointed at its source.
pub const GRANT_WORDS: &[&str] = &[
    "unknown_capability",
    "bad_grant",
    "bad_scope",
    "scope_too_large",
    "bad_limits",
    "over_ceiling",
];

fn grant_word(w: &str) -> Option<&'static str> {
    GRANT_WORDS.iter().copied().find(|x| *x == w)
}

/// Why a `set` failed. The gateway's refusal of one named grant is kept
/// apart: a create that asked for that grant by name is answered with it.
/// Everything else is said in the host's words alone, and stays in the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetError {
    /// The gateway refused `grant` with `word`, one of [`GRANT_WORDS`].
    Grant { grant: String, word: &'static str },
    /// Anything else: the socket, a timeout, a reply that does not read, a refusal of another kind.
    Other(String),
}

impl std::fmt::Display for SetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // The word alone, as the gateway logs it: no name with it.
            SetError::Grant { word, .. } => write!(f, "the gateway refused the registration: {word}"),
            SetError::Other(s) => f.write_str(s),
        }
    }
}

/// A grant's name as the broker's config allows one (`^[a-z0-9][a-z0-9._-]{0,63}$`):
/// what the gateway's answer may name for the runner to pass the name on.
fn grant_name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().enumerate().all(|(i, b)| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || (i > 0 && b"._-".contains(&b))
        })
}

fn check_ok(reply: &serde_json::Value) -> Result<(), SetError> {
    if reply.get("ok").and_then(|v| v.as_bool()) == Some(true) {
        return Ok(());
    }
    if let Some(err) = reply.get("error").and_then(|v| v.as_str()) {
        // A refused grant: the gateway names it and ends with its closed word
        // (`table.rs`: `grant <name>: <word>`). Kept apart when both are
        // plain; anything else is the word alone, as before.
        if let Some((name, word)) = err.strip_prefix("grant ").and_then(|rest| rest.split_once(": ")) {
            if grant_name_ok(name) {
                if let Some(word) = grant_word(word) {
                    return Err(SetError::Grant { grant: name.to_string(), word });
                }
            }
        }
        return Err(SetError::Other(format!("the gateway refused the registration: {}", refusal_word(err))));
    }
    Err(SetError::Other("register.sock unexpected reply".to_string()))
}

async fn run_registry(
    register_sock: PathBuf,
    service_uid: Option<u32>,
    mut cmd_rx: mpsc::Receiver<RegCmd>,
) {
    let mut active: BTreeMap<u16, SlotReg> = BTreeMap::new();
    let mut generation: u64 = 0;
    let mut conn: Option<RegConn> = connect_and_sync(&register_sock, service_uid, &active).await.ok();

    loop {
        if let Some(c) = conn.as_mut() {
            tokio::select! {
                cmd = cmd_rx.recv() => {
                    let Some(cmd) = cmd else { return; };
                    handle_reg_cmd(&register_sock, service_uid, &mut conn, &mut active, &mut generation, cmd).await;
                    if conn.is_none() && !active.is_empty() {
                        if let Ok(fresh) = connect_and_sync(&register_sock, service_uid, &active).await {
                            tracing::info!(slots = active.len(), "capability register.sock reconnected and synced immediately");
                            conn = Some(fresh);
                        }
                    }
                }
                res = c.reader.fill_buf() => {
                    match res {
                        Ok(&[]) => tracing::warn!("capability register.sock closed (EOF); reconnecting"),
                        Ok(_) => tracing::warn!("capability register.sock unexpected data; reconnecting"),
                        Err(e) => tracing::warn!(error = %e, "capability register.sock read failed; reconnecting"),
                    }
                    conn = None;
                    if let Ok(fresh) = connect_and_sync(&register_sock, service_uid, &active).await {
                        tracing::info!(slots = active.len(), "capability register.sock reconnected and synced");
                        conn = Some(fresh);
                    }
                }
            }
        } else {
            tokio::select! {
                cmd = cmd_rx.recv() => {
                    let Some(cmd) = cmd else { return; };
                    handle_reg_cmd(&register_sock, service_uid, &mut conn, &mut active, &mut generation, cmd).await;
                    if conn.is_none() && !active.is_empty() {
                        if let Ok(fresh) = connect_and_sync(&register_sock, service_uid, &active).await {
                            tracing::info!(slots = active.len(), "capability register.sock reconnected and synced immediately");
                            conn = Some(fresh);
                        }
                    }
                }
                _ = tokio::time::sleep(REG_RECONNECT_INTERVAL) => {
                    if let Ok(fresh) = connect_and_sync(&register_sock, service_uid, &active).await {
                        tracing::info!(slots = active.len(), "capability register.sock connected and synced");
                        conn = Some(fresh);
                    }
                }
            }
        }
    }
}

async fn handle_reg_cmd(
    register_sock: &PathBuf,
    service_uid: Option<u32>,
    conn: &mut Option<RegConn>,
    active: &mut BTreeMap<u16, SlotReg>,
    generation: &mut u64,
    cmd: RegCmd,
) {
    match cmd {
        RegCmd::Set { slot, uid, principal, grants, reply } => {
            let res = handle_set(
                register_sock,
                service_uid,
                conn,
                active,
                generation,
                slot,
                uid,
                principal,
                grants,
            )
            .await;
            let _ = reply.send(res);
        }
        RegCmd::Clear { slot, reply } => {
            let res = handle_clear(register_sock, service_uid, conn, active, slot).await;
            let _ = reply.send(res);
        }
        RegCmd::Counts { slot, reply } => {
            let res = handle_counts(register_sock, service_uid, conn, active, slot).await;
            let _ = reply.send(res);
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_set(
    register_sock: &PathBuf,
    service_uid: Option<u32>,
    conn: &mut Option<RegConn>,
    active: &mut BTreeMap<u16, SlotReg>,
    generation: &mut u64,
    slot: u16,
    uid: u32,
    principal: Principal,
    grants: serde_json::Value,
) -> Result<u64, SetError> {
    if conn.is_none() {
        match connect_and_sync(register_sock, service_uid, active).await {
            Ok(c) => *conn = Some(c),
            Err(e) => {
                // F-5(a): fail closed if a set (potentially narrowing/revoke) fails while disconnected.
                active.remove(&slot);
                return Err(e);
            }
        }
    }
    *generation += 1;
    let gen = *generation;
    let msg = serde_json::json!({
        "op": "set",
        "slot": slot,
        "uid": uid,
        "generation": gen,
        "principal": principal,
        "grants": grants,
    });
    let mut retried = false;
    let resp = match conn.as_mut().unwrap().roundtrip(&msg).await {
        Ok(r) => r,
        Err(first_err) => {
            // F-5(a): `set` may already have been applied by the service before the error/timeout.
            // Remove `slot` from `active` immediately so neither a retry `sync` nor the reconnect
            // loop ever restores old, wider grants.
            active.remove(&slot);
            *conn = None;
            if first_err.kind() == io::ErrorKind::TimedOut {
                // F-10: keep per-op deadline bounded on a slow reply instead of retrying.
                return Err(SetError::Other(format!("register.sock set: {first_err}")));
            }
            // Connection dropped just before/during write (e.g. capability service restart):
            // reconnect, sync remaining active slots, and retry once.
            let mut fresh = connect_and_sync(register_sock, service_uid, active)
                .await
                .map_err(|e| SetError::Other(format!("register.sock write: {first_err}; reconnect: {e}")))?;
            let r = fresh
                .roundtrip(&msg)
                .await
                .map_err(|e| SetError::Other(format!("register.sock set: {e}")))?;
            *conn = Some(fresh);
            retried = true;
            r
        }
    };
    match check_ok(&resp) {
        Ok(()) => {}
        // A refusal of the retry: the slot has left `active` and the service holds nothing for
        // it, so the change is not "nothing changed". Not `Grant`, which callers answer as a
        // refused change that leaves the guest as it was: the caller fails closed.
        Err(SetError::Grant { word, .. }) if retried => {
            return Err(SetError::Other(format!("the gateway refused the retried registration: {word}")));
        }
        Err(e) => return Err(e),
    }
    active.insert(slot, SlotReg { slot, uid, generation: gen, principal, grants });
    Ok(gen)
}

async fn handle_clear(
    register_sock: &PathBuf,
    service_uid: Option<u32>,
    conn: &mut Option<RegConn>,
    active: &mut BTreeMap<u16, SlotReg>,
    slot: u16,
) -> (BTreeMap<String, CapCounts>, bool) {
    // Remove from local active table immediately so any subsequent sync never re-exports this slot.
    active.remove(&slot);
    if conn.is_none() {
        match connect_and_sync(register_sock, service_uid, active).await {
            Ok(c) => *conn = Some(c),
            Err(_) => {
                tracing::warn!(slot, "cap register.sock unreachable during clear");
                return (BTreeMap::new(), false);
            }
        }
    }
    let msg = serde_json::json!({ "op": "clear", "slot": slot });
    let resp = match conn.as_mut().unwrap().roundtrip(&msg).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(slot, error = %e, "cap register.sock clear failed");
            *conn = None;
            return (BTreeMap::new(), false);
        }
    };
    if check_ok(&resp).is_err() {
        // F-13: drop the connection on a refused clear so reconnect/resync clears stale grants
        // instead of leaving them registered on the capability service.
        tracing::warn!(slot, "cap register.sock clear refused; dropping connection");
        *conn = None;
        return (BTreeMap::new(), false);
    }
    (caps_of(&resp), true)
}

/// The `caps` of a `clear` or `counts` answer: at most [`CAP_NAMES_MAX`] of them.
fn caps_of(resp: &serde_json::Value) -> BTreeMap<String, CapCounts> {
    let mut caps: BTreeMap<String, CapCounts> = resp
        .get("caps")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    if caps.len() > CAP_NAMES_MAX {
        caps = caps.into_iter().take(CAP_NAMES_MAX).collect();
    }
    caps
}

/// `counts` for a slot: its counters so far, the slot left registered. A refusal leaves the
/// connection as it is (a gateway from before the op says `unknown op`, and every other call
/// still works on it); a connection that broke is dropped, as at `clear`.
async fn handle_counts(
    register_sock: &PathBuf,
    service_uid: Option<u32>,
    conn: &mut Option<RegConn>,
    active: &BTreeMap<u16, SlotReg>,
    slot: u16,
) -> Option<BTreeMap<String, CapCounts>> {
    if !active.contains_key(&slot) {
        return Some(BTreeMap::new());
    }
    if conn.is_none() {
        match connect_and_sync(register_sock, service_uid, active).await {
            Ok(c) => *conn = Some(c),
            Err(_) => {
                tracing::warn!(slot, "cap register.sock unreachable for counts");
                return None;
            }
        }
    }
    let resp = match conn.as_mut()?.roundtrip(&serde_json::json!({ "op": "counts", "slot": slot })).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(slot, error = %e, "cap register.sock counts failed");
            *conn = None;
            return None;
        }
    };
    if check_ok(&resp).is_err() {
        // At every read of a running sandbox's counts: not a warning each time.
        tracing::debug!(slot, "cap register.sock counts refused (a gateway from before the counts op)");
        return None;
    }
    Some(caps_of(&resp))
}

#[cfg(test)]
mod tests {
    /// HS-159: the trust is passed on as the broker gave it, never sent as `false`, and absent reads `false`.
    #[test]
    fn a_principals_trust_is_sent_only_when_true_and_an_absent_key_is_untrusted() {
        let plain: Principal = serde_json::from_str(r#"{"client":"a","sandbox":"s","session":"1"}"#).unwrap();
        assert!(!plain.trusted);
        assert_eq!(serde_json::to_value(&plain).unwrap(), serde_json::json!({"client":"a","sandbox":"s","session":"1"}));
        let trusted: Principal = serde_json::from_str(r#"{"client":"a","sandbox":"s","session":"1","trusted":true}"#).unwrap();
        assert_eq!(serde_json::to_value(&trusted).unwrap(), serde_json::json!({"client":"a","sandbox":"s","session":"1","trusted":true}));
        assert!(serde_json::from_str::<Principal>(r#"{"client":"a","sandbox":"s","session":"1","extra":1}"#).is_err());
    }

    /// compat(HS-86): a broker not yet redeployed names the principal's first field `agent`.
    #[test]
    fn a_principal_under_the_old_agent_key_is_read_and_both_keys_are_refused() {
        let old: Principal = serde_json::from_str(r#"{"agent":"agent-a","sandbox":"sw-agent-a-1","session":"s-1"}"#).unwrap();
        let new: Principal = serde_json::from_str(r#"{"client":"agent-a","sandbox":"sw-agent-a-1","session":"s-1"}"#).unwrap();
        assert_eq!(old, new);
        assert_eq!(serde_json::to_value(&new).unwrap()["client"], "agent-a");
        assert!(serde_json::to_value(&new).unwrap().get("agent").is_none());
        assert!(serde_json::from_str::<Principal>(r#"{"agent":"a","client":"a","sandbox":"s","session":"1"}"#).is_err());
    }

    use super::*;
    use tokio::net::UnixListener;

    #[tokio::test]
    async fn registry_set_sync_on_restart_and_clear_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let reg_sock = dir.path().join("register.sock");

        #[derive(Default)]
        struct ServerState {
            slots: BTreeMap<u16, serde_json::Value>,
            ops: Vec<String>,
            reject_unknown: bool,
        }
        let state = Arc::new(Mutex::new(ServerState::default()));

        let spawn_server = |sock: PathBuf, st: Arc<Mutex<ServerState>>| {
            let _ = std::fs::remove_file(&sock);
            let listener = UnixListener::bind(&sock).unwrap();
            let (stop_tx, mut stop_rx) = watch::channel(false);
            let task = tokio::spawn(async move {
                loop {
                    let accepted = tokio::select! {
                        _ = stop_rx.changed() => break,
                        r = listener.accept() => r,
                    };
                    let Ok((stream, _)) = accepted else { break };
                    let st = Arc::clone(&st);
                    let mut stop = stop_rx.clone();
                    tokio::spawn(async move {
                        let (r, mut w) = stream.into_split();
                        let mut reader = BufReader::new(r);
                        let mut line = String::new();
                        loop {
                            line.clear();
                            let n = tokio::select! {
                                _ = stop.changed() => break,
                                r = reader.read_line(&mut line) => r.unwrap_or(0),
                            };
                            if n == 0 {
                                // EOF clears all guest slots fail-closed.
                                st.lock().unwrap().slots.clear();
                                break;
                            }
                            let v: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
                            let op = v["op"].as_str().unwrap().to_string();
                            let reply = {
                                let mut s = st.lock().unwrap();
                                s.ops.push(op.clone());
                                match op.as_str() {
                                    "sync" => {
                                        s.slots.clear();
                                        for entry in v["slots"].as_array().unwrap() {
                                            let slot = entry["slot"].as_u64().unwrap() as u16;
                                            s.slots.insert(slot, entry.clone());
                                        }
                                        serde_json::json!({ "ok": true })
                                    }
                                    "set" => {
                                        if s.reject_unknown && v["grants"].get("bogus.cap").is_some() {
                                            // As the gateway words it (cap-gateway/src/table.rs).
                                            serde_json::json!({ "error": "grant bogus.cap: unknown_capability" })
                                        } else {
                                            let slot = v["slot"].as_u64().unwrap() as u16;
                                            s.slots.insert(slot, v);
                                            serde_json::json!({ "ok": true })
                                        }
                                    }
                                    "clear" => {
                                        let slot = v["slot"].as_u64().unwrap() as u16;
                                        s.slots.remove(&slot);
                                        serde_json::json!({
                                            "ok": true,
                                            "caps": {
                                                "git.push": { "granted": 2, "refused": { "scope": 1 } }
                                            }
                                        })
                                    }
                                    _ => serde_json::json!({ "error": "bad op" }),
                                }
                            };
                            let mut out = serde_json::to_vec(&reply).unwrap();
                            out.push(b'\n');
                            if w.write_all(&out).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            });
            (stop_tx, task)
        };

        let (stop1, t1) = spawn_server(reg_sock.clone(), Arc::clone(&state));
        let reg = CapRegistry::new(reg_sock.clone(), Some(unsafe { libc::geteuid() }));

        let principal = Principal {
            client: "agent-a".into(),
            sandbox: "sw-agent-a-1".into(),
            session: "s-1".into(),
            trusted: false,
        };
        let gen1 = reg
            .set(0, 920000, principal.clone(), serde_json::json!({"git.push": {}}))
            .await
            .unwrap();
        assert_eq!(gen1, 1);
        assert_eq!(state.lock().unwrap().slots[&0]["generation"], 1);

        // Menu refusal fails loud and does not replace active slot.
        state.lock().unwrap().reject_unknown = true;
        let err = reg
            .set(0, 920000, principal.clone(), serde_json::json!({"bogus.cap": {}}))
            .await
            .unwrap_err();
        // The refused grant and the gateway's closed word come back apart; the log has the word alone.
        assert_eq!(err, SetError::Grant { grant: "bogus.cap".into(), word: "unknown_capability" });
        assert_eq!(err.to_string(), "the gateway refused the registration: unknown_capability");
        assert!(state.lock().unwrap().slots[&0]["grants"].get("git.push").is_some());

        // Simulate capability service restart: kill server 1, wipe server state, start server 2.
        let _ = stop1.send(true);
        t1.await.unwrap();
        state.lock().unwrap().slots.clear();
        state.lock().unwrap().ops.clear();
        let (stop2, t2) = spawn_server(reg_sock.clone(), Arc::clone(&state));

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            if state.lock().unwrap().slots.contains_key(&0) {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline, "did not sync after restart");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(state.lock().unwrap().ops.contains(&"sync".to_string()));

        // Clear returns caps counters and removes slot.
        let caps = reg.clear(0).await;
        assert_eq!(caps["git.push"].granted, 2);
        assert_eq!(caps["git.push"].refused["scope"], 1);
        assert!(!state.lock().unwrap().slots.contains_key(&0));

        // Dropping CapRegistry disconnects register.sock -> server wipes remaining slots on EOF.
        reg.set(1, 920001, principal, serde_json::json!({"web.fetch": {}}))
            .await
            .unwrap();
        assert!(state.lock().unwrap().slots.contains_key(&1));
        drop(reg);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            if state.lock().unwrap().slots.is_empty() {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline, "server did not clear slots on EOF");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let _ = stop2.send(true);
        t2.await.unwrap();
    }

    /// A refusal of a grant on the first roundtrip is `Grant` (nothing changed, the slot stays in
    /// `active`). One that comes from the retry after a dropped connection is `Other`: the slot
    /// left `active` and the restarted service holds nothing for it, so the caller must fail closed.
    #[tokio::test]
    async fn a_grant_refusal_after_a_reconnect_is_not_a_clean_refusal() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let principal = Principal { client: "agent-a".into(), sandbox: "sw-agent-a-1".into(), session: "s-1".into(), trusted: false };
        for drop_first in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let sock = dir.path().join("register.sock");
            let listener = UnixListener::bind(&sock).unwrap();
            let conns = Arc::new(AtomicUsize::new(0));
            let conns_srv = Arc::clone(&conns);
            let srv = tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else { break };
                    let n = conns_srv.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        let (r, mut w) = stream.into_split();
                        let mut reader = BufReader::new(r);
                        let mut line = String::new();
                        loop {
                            line.clear();
                            if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                                break;
                            }
                            let v: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
                            let reply = match v["op"].as_str().unwrap() {
                                // The first connection dies on its first set, unanswered.
                                "set" if drop_first && n == 0 => break,
                                "set" => serde_json::json!({ "error": "grant git.push: bad_scope" }),
                                _ => serde_json::json!({ "ok": true }),
                            };
                            let mut out = serde_json::to_vec(&reply).unwrap();
                            out.push(b'\n');
                            if w.write_all(&out).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            });
            let reg = CapRegistry::new(sock.clone(), Some(unsafe { libc::geteuid() }));
            let err = reg
                .set(0, 920000, principal.clone(), serde_json::json!({"git.push": {}}))
                .await
                .unwrap_err();
            if drop_first {
                assert!(matches!(err, SetError::Other(_)), "{err:?}");
                assert!(conns.load(Ordering::SeqCst) >= 2, "it reconnected and retried");
            } else {
                assert!(matches!(err, SetError::Grant { word: "bad_scope", .. }), "{err:?}");
            }
            srv.abort();
        }
    }

    #[tokio::test]
    async fn reg_conn_rejects_oversized_reply_line() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("reg-big.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();

        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = tokio::io::AsyncReadExt::read(&mut s, &mut buf).await;
            let mut big = vec![b'x'; 260 * 1024];
            big.push(b'\n');
            let _ = s.write_all(&big).await;
        });

        let mut conn = RegConn::connect(&sock, None).await.unwrap();
        let err = conn.roundtrip(&serde_json::json!({ "op": "sync", "slots": [] })).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn reg_conn_rejects_wrong_peer_uid() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("reg-uid.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let srv = tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let my_uid = unsafe { libc::geteuid() };
        let wrong_uid = if my_uid == 0 { 1 } else { my_uid.wrapping_add(1) };
        let err = match RegConn::connect(&sock, Some(wrong_uid)).await {
            Ok(_) => panic!("expected PermissionDenied for mismatched peer uid"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn a_narrowing_set_that_times_out_fails_closed_on_resync() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("reg-timeout.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();

        let slots: Arc<Mutex<BTreeMap<u16, serde_json::Value>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let stall_next_set = Arc::new(AtomicBool::new(false));
        let sync_seen = Arc::new(tokio::sync::Notify::new());

        let (stop_tx, mut stop_rx) = watch::channel(false);
        let slots_srv = Arc::clone(&slots);
        let stall_srv = Arc::clone(&stall_next_set);
        let sync_srv = Arc::clone(&sync_seen);
        let srv = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    _ = stop_rx.changed() => break,
                    r = listener.accept() => r,
                };
                let Ok((stream, _)) = accepted else { break };
                let slots = Arc::clone(&slots_srv);
                let stall = Arc::clone(&stall_srv);
                let notify = Arc::clone(&sync_srv);
                let mut stop = stop_rx.clone();
                tokio::spawn(async move {
                    let (r, mut w) = stream.into_split();
                    let mut reader = BufReader::new(r);
                    let mut line = String::new();
                    loop {
                        line.clear();
                        let n = tokio::select! {
                            _ = stop.changed() => break,
                            r = reader.read_line(&mut line) => r.unwrap_or(0),
                        };
                        if n == 0 {
                            break;
                        }
                        let v: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
                        let op = v["op"].as_str().unwrap().to_string();
                        if op == "set" && stall.swap(false, Ordering::SeqCst) {
                            // Slow service applies the narrowing set, then hangs past REG_REPLY_TIMEOUT.
                            let slot = v["slot"].as_u64().unwrap() as u16;
                            slots.lock().unwrap().insert(slot, v);
                            let _ = stop.changed().await;
                            break;
                        }
                        let reply = match op.as_str() {
                            "sync" => {
                                let mut s = slots.lock().unwrap();
                                s.clear();
                                for entry in v["slots"].as_array().unwrap() {
                                    let slot = entry["slot"].as_u64().unwrap() as u16;
                                    s.insert(slot, entry.clone());
                                }
                                notify.notify_waiters();
                                serde_json::json!({ "ok": true })
                            }
                            "set" => {
                                let slot = v["slot"].as_u64().unwrap() as u16;
                                slots.lock().unwrap().insert(slot, v);
                                serde_json::json!({ "ok": true })
                            }
                            _ => serde_json::json!({ "ok": true }),
                        };
                        let mut out = serde_json::to_vec(&reply).unwrap();
                        out.push(b'\n');
                        if w.write_all(&out).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let reg = CapRegistry::new(sock.clone(), Some(unsafe { libc::geteuid() }));
        let principal = Principal {
            client: "agent-a".into(),
            sandbox: "sw-a-1".into(),
            session: "s-1".into(),
            trusted: false,
        };
        reg.set(0, 920000, principal.clone(), serde_json::json!({ "git.push": {} }))
            .await
            .unwrap();
        assert!(slots.lock().unwrap()[&0]["grants"].get("git.push").is_some());

        // Narrowing `set` times out after REG_REPLY_TIMEOUT (5 s).
        stall_next_set.store(true, Ordering::SeqCst);
        let err = reg
            .set(0, 920000, principal, serde_json::json!({}))
            .await
            .unwrap_err();
        let err = err.to_string();
        assert!(err.contains("timed out"), "{err}");

        // Wait for the registry's reconnect + sync; slot 0 must NOT be restored with wider grants.
        tokio::time::timeout(Duration::from_secs(3), sync_seen.notified())
            .await
            .expect("registry reconnected and synced");
        assert!(
            !slots.lock().unwrap().contains_key(&0),
            "sync must fail closed and never restore wider grants after a timed-out narrowing set"
        );

        drop(reg);
        let _ = stop_tx.send(true);
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn refused_clear_drops_connection_and_resyncs_without_slot() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("reg-clear-refuse.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();

        let slots: Arc<Mutex<BTreeMap<u16, serde_json::Value>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let sync_count = Arc::new(AtomicUsize::new(0));
        let sync_seen = Arc::new(tokio::sync::Notify::new());

        let (stop_tx, mut stop_rx) = watch::channel(false);
        let slots_srv = Arc::clone(&slots);
        let sync_count_srv = Arc::clone(&sync_count);
        let sync_notify = Arc::clone(&sync_seen);
        let srv = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    _ = stop_rx.changed() => break,
                    r = listener.accept() => r,
                };
                let Ok((stream, _)) = accepted else { break };
                let slots = Arc::clone(&slots_srv);
                let sync_count = Arc::clone(&sync_count_srv);
                let notify = Arc::clone(&sync_notify);
                let mut stop = stop_rx.clone();
                tokio::spawn(async move {
                    let (r, mut w) = stream.into_split();
                    let mut reader = BufReader::new(r);
                    let mut line = String::new();
                    loop {
                        line.clear();
                        let n = tokio::select! {
                            _ = stop.changed() => break,
                            r = reader.read_line(&mut line) => r.unwrap_or(0),
                        };
                        if n == 0 {
                            break;
                        }
                        let v: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
                        let op = v["op"].as_str().unwrap().to_string();
                        let reply = match op.as_str() {
                            "sync" => {
                                let mut s = slots.lock().unwrap();
                                s.clear();
                                for entry in v["slots"].as_array().unwrap() {
                                    let slot = entry["slot"].as_u64().unwrap() as u16;
                                    s.insert(slot, entry.clone());
                                }
                                sync_count.fetch_add(1, Ordering::SeqCst);
                                notify.notify_waiters();
                                serde_json::json!({ "ok": true })
                            }
                            "set" => {
                                let slot = v["slot"].as_u64().unwrap() as u16;
                                slots.lock().unwrap().insert(slot, v);
                                serde_json::json!({ "ok": true })
                            }
                            "clear" => {
                                // Intentionally refuse clear without removing slot on server yet.
                                serde_json::json!({ "error": "refused" })
                            }
                            _ => serde_json::json!({ "ok": true }),
                        };
                        let mut out = serde_json::to_vec(&reply).unwrap();
                        out.push(b'\n');
                        if w.write_all(&out).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let reg = CapRegistry::new(sock.clone(), Some(unsafe { libc::geteuid() }));
        let principal = Principal {
            client: "agent-a".into(),
            sandbox: "sw-a-1".into(),
            session: "s-1".into(),
            trusted: false,
        };
        reg.set(0, 920000, principal, serde_json::json!({ "git.push": {} }))
            .await
            .unwrap();
        assert!(slots.lock().unwrap().contains_key(&0));
        let before_syncs = sync_count.load(Ordering::SeqCst);

        let (caps, acked) = reg.clear_status(0).await;
        assert!(!acked);
        assert!(caps.is_empty());

        // Refused clear must drop the connection and trigger a reconnect `sync` without slot 0.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while sync_count.load(Ordering::SeqCst) <= before_syncs {
            assert!(tokio::time::Instant::now() < deadline, "did not reconnect and sync after refused clear");
            let _ = tokio::time::timeout(Duration::from_millis(50), sync_seen.notified()).await;
        }
        assert!(!slots.lock().unwrap().contains_key(&0), "resync after refused clear must drop slot 0");

        drop(reg);
        let _ = stop_tx.send(true);
        srv.await.unwrap();
    }

    /// The error `set` hands back names the socket and the cause: it is what
    /// the runtime logs when a registration fails.
    #[tokio::test]
    async fn a_failed_registration_says_why() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("register.sock");
        let principal = Principal {
            client: "agent-a".into(),
            sandbox: "sw-agent-a-1".into(),
            session: "s-1".into(),
            trusted: false,
        };
        // Nothing listens.
        let reg = CapRegistry::new(sock.clone(), None);
        let e = reg.set(0, 920000, principal.clone(), serde_json::json!({})).await.unwrap_err().to_string();
        assert!(e.contains("register.sock connect"), "{e}");
        assert!(e.contains(&sock.display().to_string()), "{e}");
        // Something listens, but not as the uid expected.
        let _listener = UnixListener::bind(&sock).unwrap();
        let me = unsafe { libc::geteuid() };
        let reg = CapRegistry::new(sock.clone(), Some(me + 1));
        let e = reg.set(0, 920000, principal, serde_json::json!({})).await.unwrap_err().to_string();
        assert!(e.contains(&format!("peer uid {me} does not match expected {}", me + 1)), "{e}");
    }

    /// The gateway's refusal of one grant is kept apart (its name and its
    /// closed word); any other answer is its last word alone, as before, and
    /// a name that is not a grant's own shape is not passed on either.
    #[test]
    fn a_gateway_refusal_is_its_last_word_alone_but_a_grants_is_kept_apart() {
        let refused = |e: &str| check_ok(&serde_json::json!({ "ok": false, "error": e })).unwrap_err();
        let last_word = |e: &str| refused(e).to_string();
        for w in GRANT_WORDS {
            let e = refused(&format!("grant git.push: {w}"));
            assert_eq!(e, SetError::Grant { grant: "git.push".into(), word: w }, "{w}");
            assert_eq!(e.to_string(), format!("the gateway refused the registration: {w}"), "the word alone");
        }
        // A name that is not a grant's shape, or no name: the last word alone, as before.
        assert_eq!(last_word("grant \"x y\": unknown_capability"), "the gateway refused the registration: unknown_capability");
        assert_eq!(last_word("grant : unknown_capability"), "the gateway refused the registration: unknown_capability");
        assert_eq!(last_word("grant BadCap: unknown_capability"), "the gateway refused the registration: unknown_capability");
        // A word that is plain but not one of the closed ones.
        assert_eq!(last_word("grant x: not_a_word"), "the gateway refused the registration: not_a_word");
        assert!(matches!(refused("grant x: not_a_word"), SetError::Other(_)));
        for odd in ["unknown capability: bogus.cap", "grant x: Sec-ret", "", &"a".repeat(41)] {
            assert_eq!(last_word(odd), "the gateway refused the registration: refused", "{odd:?}");
        }
        // The gateway's other refusals (a stale connection, the principal, the uid) are its words alone.
        assert!(matches!(refused("stale connection"), SetError::Other(_)));
        assert!(matches!(refused("principal"), SetError::Other(_)));
        assert!(matches!(refused("uid: another slot's"), SetError::Other(_)));
        assert_eq!(check_ok(&serde_json::json!({})).unwrap_err().to_string(), "register.sock unexpected reply");
    }
}
