//! Per-guest `hostside-gateway-front` process management and persistent capability
//! service slot registration (`register.sock`, `R-9`, `H-11`, `H-12`).
//!
//! Like `proxy.rs`, `hostside-runner` links nothing of `hostside-gateway-front` (`H-8`): it
//! launches the binary with `fd 3 = v.sock_1081`, `--front <cap_front_sock>`,
//! `cap_uid`, and `cap_fronts/<id>` cgroup, and speaks JSON-lines over
//! stdin/stdout (`ready`, `revoke`, `counters`, `shutdown`).
//!
//! `CapRegistry` maintains a persistent Unix connection to `cap_register_sock`,
//! claiming its active slots again on initial connect or capability-service
//! restart (a `claim`, then one `set` a slot), registering slots (`set`) before
//! `hostside-gateway-front` starts, bumping `generation` on live `PUT /v1/vms/{id}/grants`, and
//! clearing slots (`clear`) unconditionally in `end()` (returning per-capability `{granted, refused}`
//! counters for `last_end.usage.caps`). A `set` the gateway refuses for one grant comes back as
//! `SetError::Grant`, the grant and its closed word, for the runtime to answer a create with
//! (`error::ApiError::grant_refused`). A trusted client's own capabilities (proposal 0013)
//! travel the same way as the `own` of the slot's `set` ([`OwnPart`]), carried and never read:
//! sent at a create or a start, every grants change and every reconnect, and
//! dropped from the runner's memory first at a revoke. The names of the part granted travel beside
//! it in their own field, `own_grants` (HS-206), never as keys of `grants`, which are the menu's
//! alone: stated by a create, a start and a change of grants, kept with the slot and sent on every
//! line for it, emptied with the part at a revoke. A part the gateway refuses comes back as
//! `SetError::Own`, where and its closed word, in the gateway's closed forms alone: any other
//! answer about a part is one fixed refusal, carrying nothing of the reply (`check_ok`). Every
//! `claim` carries the registry's `instance`
//! (`new_instance`): the gateway keeps a claimed slot only if this process set it, and one
//! runner process holds the registration at a time: a claim under another `instance` while the
//! holder's connection stands is refused, and this registry takes that as any refused claim
//! (`claim_then_set`).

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

/// The longest line the gateway takes on `register.sock`: a copy of its `register.rs`,
/// `LINE_MAX`, pointed at its source. On a longer one the gateway ends the connection and
/// answers nothing, so the runner bounds what it writes ([`RegConn::roundtrip`]): a line over
/// it is not sent.
const LINE_MAX: usize = 256 << 10;

/// A line over [`LINE_MAX`]: not written, and the connection stands.
#[derive(Debug)]
struct TooLong(usize);

impl std::fmt::Display for TooLong {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "a line of {} bytes is over the gateway's 256 KiB: not sent", self.0)
    }
}

impl std::error::Error for TooLong {}

/// Whether a round trip failed with [`TooLong`]: nothing was written.
fn not_sent(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<TooLong>())
}

/// The runner's error line for a slot refused in a reconnect's sequence, the line an operator
/// matches on now that `hostside_gateway_sync_rejected_total` is gone (docs/cap.md, *Metrics*):
/// one fixed text, and two fields alone, `slot` and `word`. Pinned by test; change it only as
/// an operator-visible change.
pub const SLOT_REFUSED_AFTER_CLAIM: &str = "capability register.sock: a slot's registration was refused after the claim; the slot is cleared, and asked for again at the next reconnect";

/// The `word` of [`SLOT_REFUSED_AFTER_CLAIM`] for a `set` the runner did not send for its
/// length: the runner's own closed word, where there is no gateway's.
pub const WORD_LINE_TOO_LONG: &str = "line_too_long";

/// The `word` of [`SLOT_REFUSED_AFTER_CLAIM`] for a refused `set`: one of [`GRANT_WORDS`]
/// or [`OWN_WORDS`] when the gateway's refusal is or ends with one, else `refused`. A closed
/// set: whatever else a reply's `error` holds, none of it reaches the line (an operator matches
/// on the word, and a reply is not ours to journal). An answer about a part outside the
/// gateway's closed forms is [`REFUSED`] ([`check_ok`]), so its word is `refused`, never a
/// last word of the reply's.
fn refused_word(e: &SetError) -> &'static str {
    match e {
        SetError::Grant { word, .. } | SetError::Own { word, .. } => word,
        SetError::Other(s) => s.strip_prefix("the gateway refused the registration: ").and_then(grant_word).unwrap_or("refused"),
    }
}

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

// ------------------------------------------------------- a sandbox's own capabilities

/// A trusted client's own capabilities (proposal 0013, stage 1): the `own` object of a create's
/// or a start's body, carried to the gateway as the `own` of the slot's `set` and read by the
/// runner nowhere. It holds keys (`H-56`): no file, record, log line or error gets a byte of
/// it, so its `Debug` prints a fixed word, and every struct that holds one (the API's request,
/// [`SlotReg`], a [`RegCmd`]) prints no more of it than that.
#[derive(Clone, Serialize)]
#[serde(transparent)]
pub struct OwnPart(serde_json::Value);

impl std::fmt::Debug for OwnPart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OwnPart(..)")
    }
}

/// An `own` that is given and is not an object (`null`, a string, an array, a number, a
/// boolean): the API answers `bad_request`, in a fixed sentence that quotes nothing of the
/// body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotAnObject;

impl OwnPart {
    /// The `own` field of a create's or a start's body, as the API reads it ([`crate::api`]):
    /// `None` is the field absent, which is no part; `Some(v)` is a value given, of which an
    /// object alone is the part. Anything else given is [`NotAnObject`], a JSON `null` as much
    /// as a string or an array: absent and `null` are two things to the API, and only the
    /// first is no part. (Not so on the line to the gateway, where `"own": null` is what a
    /// revoke sends.) Nothing of the object is read.
    pub fn of_body(v: Option<serde_json::Value>) -> Result<Option<OwnPart>, NotAnObject> {
        match v {
            None => Ok(None),
            Some(v @ serde_json::Value::Object(_)) => Ok(Some(OwnPart(v))),
            Some(_) => Err(NotAnObject),
        }
    }
}

/// What a `set` does to the own part of its slot (docs/cap.md, *What a `set` does to the
/// part*), with the names of the part it grants (`own_grants`, HS-206). The grants map a `set`
/// takes beside it is the menu's alone.
#[derive(Clone)]
pub(crate) enum OwnArg {
    /// The menu's grants registered or changed: the part and the part's names granted as the
    /// slot holds them, or none. Nothing of a client's can be granted by it.
    Keep,
    /// A change of grants of a running guest (`PUT /v1/vms/{id}/grants`): the part the slot
    /// holds, with these of its names granted. Refused when the runner holds no registration for
    /// the slot, since the gateway may then hold no part for it either (proposal 0016, `R-88`),
    /// and refused, nothing sent, when it names one and the slot holds no part.
    Change(Vec<String>),
    /// A create or a start: the line carries the part, or null, and these of its names granted;
    /// from then the slot holds them (or none: nothing is restored from the session before).
    Replace(Option<OwnPart>, Vec<String>),
    /// A renewal of the part's keys (proposal 0016, `R-112`): the part as the client sends it
    /// now, with fresh keys; its names granted as they are. Refused `changed`, nothing sent, when
    /// its upstreams and capabilities are not the ones the slot holds, so whatever the slot holds
    /// after it (the new keys once the line may have gone, HS-206) has the definitions it had.
    Keys(OwnPart),
    /// A revoke (`H-63`): the part and its names granted leave the runner's memory first, so no
    /// reconnect and no retry can send them again, and then the line carries `"own": null` and
    /// `"own_grants": []`.
    Revoke,
}

impl std::fmt::Debug for OwnArg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OwnArg::Keep => f.write_str("Keep"),
            OwnArg::Change(names) => f.debug_tuple("Change").field(names).finish(),
            OwnArg::Replace(own, names) => f.debug_tuple("Replace").field(own).field(names).finish(),
            OwnArg::Keys(keys) => f.debug_tuple("Keys").field(keys).finish(),
            OwnArg::Revoke => f.write_str("Revoke"),
        }
    }
}

#[derive(Clone, Serialize)]
struct SlotReg {
    slot: u16,
    uid: u32,
    generation: u64,
    /// The gateway may have discarded some counts during this slot's session.
    #[serde(skip)]
    counts_lost: bool,
    principal: Principal,
    /// The menu's grants alone.
    grants: serde_json::Value,
    /// The names of the slot's part granted, sorted, no duplicates (HS-206): on every line, `[]`
    /// when none, and none without a part.
    own_grants: Vec<String>,
    /// The part the slot holds, where it holds one: on every line the runner sends for it
    /// (including changes of grants and reconnects). Its `Debug`
    /// is the fixed word alone ([`OwnPart`]).
    own: Option<OwnPart>,
}

/// By hand, not derived: the part is printed as [`OwnPart`] prints, the fixed word alone.
impl std::fmt::Debug for SlotReg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlotReg")
            .field("slot", &self.slot)
            .field("uid", &self.uid)
            .field("generation", &self.generation)
            .field("principal", &self.principal)
            .field("grants", &self.grants)
            .field("own_grants", &self.own_grants)
            .field("own", &self.own)
            .finish()
    }
}

impl SlotReg {
    /// A set always states the slot's part, or null when it has none, and the part's names
    /// granted, `[]` when none.
    fn line(&self) -> serde_json::Value {
        serde_json::json!({
            "op": "set",
            "slot": self.slot,
            "uid": self.uid,
            "generation": self.generation,
            "principal": self.principal,
            "grants": self.grants,
            "own_grants": self.own_grants,
            "own": self.own,
        })
    }
}

enum RegCmd {
    Set {
        slot: u16,
        uid: u32,
        principal: Principal,
        grants: serde_json::Value,
        own: OwnArg,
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
/// to the slots the specific `register.sock` connection that registered them owns, so that
/// closing an old connection after a new connection's `claim` never wipes the newer
/// connection's slots: a `claim` moves the slots it keeps to the connection that claimed.
/// The same holds of a reply that never came in time (HS-207): the connection it was on is
/// retired, not closed — held open across the immediate reconnect's `claim` alone, so the
/// slots it still holds are not wiped with it.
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

    /// Registers or updates the menu's grants for `slot`, bumping `generation`, with the slot's
    /// own part and the part's names granted as it holds them ([`OwnArg::Keep`]): it grants
    /// nothing of a client's. A grant the gateway refused comes back as [`SetError::Grant`],
    /// named with its closed word; anything else is [`SetError::Other`].
    pub async fn set_menu(&self, slot: u16, uid: u32, principal: Principal, grants: serde_json::Value) -> Result<u64, SetError> {
        self.set(slot, uid, principal, grants, OwnArg::Keep).await
    }

    /// Registers or updates `slot`: `grants` the menu's, and [`OwnArg`] what the line does to
    /// the slot's own part and which of its names it grants. A create or a start sends the part
    /// it was given, a change the part held, a revoke clears it first and sends `null`. A part
    /// or a name of it the gateway refused comes back as [`SetError::Own`], with where and its
    /// closed word when both are the gateway's closed forms.
    pub(crate) async fn set(&self, slot: u16, uid: u32, principal: Principal, grants: serde_json::Value, own: OwnArg) -> Result<u64, SetError> {
        if !principal.is_valid() {
            return Err(SetError::Other("invalid principal".to_string()));
        }
        self.ensure_started();
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(RegCmd::Set { slot, uid, principal, grants, own, reply: tx })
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

    /// One line written and one read. A line over [`LINE_MAX`] is not written: the error is
    /// [`TooLong`] ([`not_sent`]), and the connection stands.
    async fn roundtrip(&mut self, msg: &serde_json::Value) -> io::Result<serde_json::Value> {
        let mut line = serde_json::to_vec(msg).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        if line.len() > LINE_MAX {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, TooLong(line.len())));
        }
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

/// The gateway's refusal of a `claim` or of the `clear` after a refused `set`, in its own words
/// where they are plain ones (`unknown op`, from a gateway from before the op; `claim: a slot
/// twice`; `claim: another runner holds the registration`, while another runner process holds
/// the registration): neither names a grant, so nothing there is not ours to log. Anything
/// else is `refused`, as [`refusal_word`] would have it; and a reply that speaks of a part
/// (`own: …`) is never the gateway's answer to these, so it is [`REFUSED`] here too, whatever
/// it says ([`check_ok`]).
fn refused(what: &str, reply: &serde_json::Value) -> SetError {
    let phrase = reply
        .get("error")
        .and_then(|v| v.as_str())
        .filter(|e| {
            !e.starts_with(OWN_PREFIX) && !e.is_empty() && e.len() <= 80 && e.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b' ' || b == b':' || b == b'_')
        })
        .unwrap_or("refused");
    SetError::Other(format!("the gateway refused the {what}: {phrase}"))
}

/// Marks every currently active slot as having potentially lost counters on the gateway.
fn lose_counts(active: &mut BTreeMap<u16, SlotReg>) {
    for entry in active.values_mut() {
        entry.counts_lost = true;
    }
}

/// Connects, and on that connection registers every active slot again: a `claim` naming each
/// by its slot and the generation it was last set with, and the runner process by its
/// `instance`, then one `set` for each, in slot order, each a round trip, each the line the
/// runner sends it today ([`SlotReg::line`]). The connection counts as established only when
/// the claim and every set have been answered.
///
/// A `set` the gateway refuses, or one over the line's limit (not sent), is that slot's
/// affair alone: logged by slot and word, cleared at the gateway so nothing stale stays
/// registered under the slot, kept in `active` and asked for again at the next reconnect, while
/// the next slot goes on. Anything else (the connection, a timeout, a refused `claim`, a
/// refused `clear`) fails the sequence whole, and the caller drops the connection: the
/// reconnect loop starts it again from the `claim`, and a prefix is never taken for a finished
/// one.
///
/// Each round trip has [`REG_REPLY_TIMEOUT`] as its bound, and the sequence has no bound of
/// its own: it takes a reply's worst case a slot, so a gateway that answers every line in
/// time is let finish however many slots there are (one that answers late fails it, at any
/// slot). A caller that waits for a reconnect waits for that: a `counts` behind a policy swap
/// (runner.md), the `clear` of an end (runtime.rs).
async fn connect_and_claim(
    path: &PathBuf,
    service_uid: Option<u32>,
    instance: u64,
    active: &mut BTreeMap<u16, SlotReg>,
) -> Result<RegConn, SetError> {
    // A claim cannot establish whether a prior connection's counters survived.
    lose_counts(active);
    let mut conn = connect_reg(path, service_uid).await?;
    claim_then_set(&mut conn, instance, active).await?;
    Ok(conn)
}

/// One connection made and no more: [`connect_and_claim`]'s first step alone, where a caller
/// holds another connection open across what follows it (HS-207).
async fn connect_reg(path: &PathBuf, service_uid: Option<u32>) -> Result<RegConn, SetError> {
    RegConn::connect(path, service_uid)
        .await
        .map_err(|e| SetError::Other(format!("register.sock connect {}: {e}", path.display())))
}

/// The sequence of a connection: the `claim`, then a `set` a slot ([`connect_and_claim`]).
async fn claim_then_set(conn: &mut RegConn, instance: u64, active: &BTreeMap<u16, SlotReg>) -> Result<(), SetError> {
    claim_slots(conn, instance, active).await?;
    set_slots(conn, active).await
}

/// The claim of a connection: every active slot named by its slot and the generation it was
/// last set with, and the runner process by its `instance` ([`new_instance`]). The gateway
/// keeps a named slot only if this process set it, so a slot another runner process on the
/// host set (the same slot and generation by chance: each counts its generations from zero)
/// is never handed to this process's guests under that process's grants; and it lets the
/// gateway tell this process's reconnect from another process's claim.
///
/// One runner process holds the registration at a time, and the gateway holds that rule: a
/// claim under another `instance` is refused while the connection that holds it has not ended
/// (`claim: another runner holds the registration`). A refused claim is taken as any is
/// ([`refused`]): the line below, with the gateway's words alone in `error`; nothing
/// registered, since no `set` follows a refused claim; and the sequence failed whole, so the
/// caller drops the connection and the reconnect loop, every [`REG_RECONNECT_INTERVAL`], tries
/// again from the claim. After a restart of this runner that is what the gateway sees first:
/// the new process's claim a moment before the old connection's end. A claim or two refused,
/// then taken, with every slot set as after any reconnect.
async fn claim_slots(conn: &mut RegConn, instance: u64, active: &BTreeMap<u16, SlotReg>) -> Result<(), SetError> {
    let claimed: Vec<(u16, u64)> = active.values().map(|s| (s.slot, s.generation)).collect();
    let reply = conn
        .roundtrip(&serde_json::json!({ "op": "claim", "instance": instance, "slots": claimed }))
        .await
        .map_err(|e| SetError::Other(format!("register.sock claim: {e}")))?;
    if reply.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        let e = refused("claim", &reply);
        tracing::warn!(error = %e, "capability register.sock: the claim was refused; registering nothing");
        return Err(e);
    }
    Ok(())
}

/// One `set` a slot, in slot order, after the claim ([`claim_then_set`]), each the line the
/// runner sends today ([`SlotReg::line`]), each a round trip. A `set` the gateway refuses, or
/// one over the line's limit (not sent), is that slot's affair alone: logged by slot and word,
/// cleared at the gateway so nothing stale stays registered under the slot, kept in `active`
/// and asked for again at the next reconnect, while the next slot goes on. Anything else (the
/// connection, a timeout) fails the sequence whole, and the caller drops the connection: the
/// reconnect loop starts it again from the `claim`, and a prefix is never taken for a finished
/// one.
async fn set_slots(conn: &mut RegConn, active: &BTreeMap<u16, SlotReg>) -> Result<(), SetError> {
    for entry in active.values() {
        let (refusal, word) = match conn.roundtrip(&entry.line()).await {
            Ok(r) => match check_ok(&r) {
                Ok(()) => (None, String::new()),
                Err(e) => {
                    let word = refused_word(&e).to_string();
                    (Some(e), word)
                }
            },
            Err(e) if not_sent(&e) => (Some(SetError::Other(e.to_string())), WORD_LINE_TOO_LONG.to_string()),
            Err(e) => {
                let e = SetError::Other(format!("register.sock set: {e}"));
                tracing::warn!(error = %e, "capability register.sock: registering the slots again failed half-way; reconnecting");
                return Err(e);
            }
        };
        if refusal.is_some() {
            tracing::error!(slot = entry.slot, word, "{SLOT_REFUSED_AFTER_CLAIM}");
            let reply = conn
                .roundtrip(&serde_json::json!({ "op": "clear", "slot": entry.slot }))
                .await
                .map_err(|e| SetError::Other(format!("register.sock clear: {e}")))?;
            if reply.get("ok").and_then(|v| v.as_bool()) != Some(true) {
                let e = refused("clear after a refused set", &reply);
                tracing::warn!(error = %e, "capability register.sock: registering the slots again failed half-way; reconnecting");
                return Err(e);
            }
        }
    }
    Ok(())
}

/// The loop's immediate reconnect, the moment a command has left the registry without a
/// connection while slots still stand: connect, claim, and one `set` a slot, one attempt.
/// A connection retired above for a reply that never came in time (`retired`, HS-207) is
/// written to and read from never again, but held open across the claim alone: the gateway
/// keeps the slots it still holds — the calls of every other running sandbox — until its end,
/// and the claim moves the ones it names to the new connection instead of clearing them with
/// the old one's. It is closed here whatever the attempt's end was: at the claim's answer, or
/// as soon as this one attempt fails, whichever is first.
async fn reconnect_now(
    register_sock: &PathBuf,
    service_uid: Option<u32>,
    instance: u64,
    active: &mut BTreeMap<u16, SlotReg>,
    retired: &mut Option<RegConn>,
) -> Option<RegConn> {
    let Some(old) = retired.take() else {
        return connect_and_claim(register_sock, service_uid, instance, active).await.ok();
    };
    // A claim cannot establish whether a prior connection's counters survived.
    lose_counts(active);
    let mut fresh = match connect_reg(register_sock, service_uid).await {
        Ok(c) => c,
        Err(_) => {
            drop(old);
            return None;
        }
    };
    let claimed = claim_slots(&mut fresh, instance, active).await;
    // The claim is answered, or this one attempt is over and has failed: the retired
    // connection is closed either way, and with it the gateway clears what it alone holds.
    drop(old);
    if claimed.is_err() {
        return None;
    }
    if set_slots(&mut fresh, active).await.is_err() {
        return None;
    }
    Some(fresh)
}

/// How the gateway's refusal of a part begins (`own.rs`, `Refused`: `own: <where>: <word>`).
const OWN_PREFIX: &str = "own:";

/// The one refusal for a reply that speaks of a part and is not in the gateway's closed forms
/// ([`own_refused`]): it carries nothing of the reply, to a caller or to the log. The last
/// word of such a reply is not always a word: a where or a word off the forms may be text of
/// the definition itself.
const REFUSED: &str = "the gateway refused the registration: refused";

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

/// The gateway's closed words for a refused own part (`own::WORDS`, in
/// crates/cap-gateway/src/own.rs, and docs/cap.md, *A trusted client's own capabilities*):
/// what its `own: <where>: <word>` ends with. The runner has no dependency on the gateway: a
/// copy, pointed at its source, and a test reads that source and holds the two together.
pub const OWN_WORDS: &[&str] = &[
    "address",
    "bad_definition",
    "changed",
    "key",
    "kind",
    "no_key",
    "no_upstream",
    "not_a_part",
    "not_allowed",
    "per_day",
    "over_per_minute",
    "over_concurrent",
    "over_body_max_bytes",
    "over_response_max_bytes",
    "over_max_secs",
    "socket",
    "too_many",
    "untrusted",
    "upstream",
];

fn own_word(w: &str) -> Option<&'static str> {
    OWN_WORDS.iter().copied().find(|x| *x == w)
}

/// A name as the gateway's menu takes an upstream's or a credential's (`valid_plain_name`, in
/// crates/cap-gateway/src/config.rs): `^[a-z0-9][a-z0-9_-]{0,63}$`.
fn plain_name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().enumerate().all(|(i, b)| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || (i > 0 && b"_-".contains(&b))
        })
}

/// The `<where>` of a refused part, as the gateway says it (docs/cap.md): `part`, or
/// `upstream <name>`, `capability <name>` or `key <name>`, the name as the menu's rule takes
/// it (`(name)` standing in where it does not: a sender's string is never echoed as it came).
/// Only these forms are passed on to a caller; the refusal's name is a capability's own, never
/// a definition's text.
fn own_place_ok(place: &str) -> bool {
    if place == "part" {
        return true;
    }
    let Some((kind, name)) = place.split_once(' ') else { return false };
    let name_ok = |rule: fn(&str) -> bool| name == "(name)" || rule(name);
    match kind {
        "upstream" | "key" => name_ok(plain_name_ok),
        "capability" => name_ok(grant_name_ok),
        _ => false,
    }
}

/// Why a `set` failed. The gateway's refusal of one named grant, and of the own part, are
/// kept apart: a create that asked for that grant, or that sent that part, is answered with
/// where and the word. Everything else is said in the host's words alone, and stays in the
/// log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetError {
    /// The gateway refused `grant` with `word`, one of [`GRANT_WORDS`].
    Grant { grant: String, word: &'static str },
    /// The gateway refused the own part of the `set` at `place` (`own: <where>: <word>`: one
    /// of the forms [`own_place_ok`] takes, nothing of a definition in it) with `word`, one of
    /// [`OWN_WORDS`].
    Own { place: String, word: &'static str },
    /// Anything else: the socket, a timeout, a reply that does not read, a refusal of another
    /// kind. An answer about a part that is not in the gateway's closed forms is [`REFUSED`],
    /// the one text that carries nothing of the reply; a grant's refusal that is not in its
    /// forms is its last word alone, as before.
    Other(String),
}

impl std::fmt::Display for SetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // The word alone, as the gateway logs it: no name with it.
            SetError::Grant { word, .. } | SetError::Own { word, .. } => {
                write!(f, "the gateway refused the registration: {word}")
            }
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

/// The gateway's refusal of a part as the runner passes it on: `own: <where>: <word>`
/// (`own.rs`, `Refused`) with the where in one of its closed forms ([`own_place_ok`]) and the
/// word one of its closed words ([`OWN_WORDS`]); `None` for any other text, whatever it says.
fn own_refused(err: &str) -> Option<SetError> {
    let (place, word) = err.strip_prefix("own: ")?.rsplit_once(": ")?;
    if !own_place_ok(place) {
        return None;
    }
    own_word(word).map(|word| SetError::Own { place: place.to_string(), word })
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
        // A refused own part: `own: <where>: <word>`, kept apart in its closed forms alone.
        // Any other answer that begins so is [`REFUSED`], and nothing of it goes on: a reply
        // is not ours to journal or to pass on, and a where or a word off the forms may be
        // text of the definition itself (a name, a key).
        if err.starts_with(OWN_PREFIX) {
            return Err(own_refused(err).unwrap_or_else(|| SetError::Other(REFUSED.to_string())));
        }
        return Err(SetError::Other(format!("the gateway refused the registration: {}", refusal_word(err))));
    }
    Err(SetError::Other("register.sock unexpected reply".to_string()))
}

/// This runner process's own number, sent as `instance` in every `claim` of its registry: the
/// gateway keeps a claimed slot only when the record was set under the same number, so the slot
/// of another runner process on the host (two live runners is a fault already; each counts its
/// generations from zero, so both can have slot 0 at generation 1) is never handed to this one's
/// connection with the other's principal and grants; and it lets the gateway tell this
/// process's reconnect from another process's claim, which it refuses while this one's
/// connection stands (`claim_then_set`). Picked once, when the registry starts, and the same on
/// every connection after. With no new dependency: the hasher's keys are the OS's
/// randomness, a process's own, and `finish` with nothing hashed is a function of them alone;
/// the 53 bits left are exact in any JSON reader.
fn new_instance() -> u64 {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    RandomState::new().build_hasher().finish() >> 11
}

async fn run_registry(
    register_sock: PathBuf,
    service_uid: Option<u32>,
    mut cmd_rx: mpsc::Receiver<RegCmd>,
) {
    let instance = new_instance();
    let mut active: BTreeMap<u16, SlotReg> = BTreeMap::new();
    let mut generation: u64 = 0;
    let mut conn: Option<RegConn> = connect_and_claim(&register_sock, service_uid, instance, &mut active).await.ok();

    loop {
        if let Some(c) = conn.as_mut() {
            tokio::select! {
                cmd = cmd_rx.recv() => {
                    let Some(cmd) = cmd else { return; };
                    let mut retired = None;
                    handle_reg_cmd(&register_sock, service_uid, instance, &mut conn, &mut retired, &mut active, &mut generation, cmd).await;
                    if conn.is_none() && !active.is_empty() {
                        if let Some(fresh) = reconnect_now(&register_sock, service_uid, instance, &mut active, &mut retired).await {
                            tracing::info!(slots = active.len(), "capability register.sock reconnected and registered its slots again immediately");
                            conn = Some(fresh);
                        }
                    }
                    // Nothing to reconnect for (the slots all went, or the connection stands):
                    // a connection retired above is closed here at once.
                    drop(retired);
                }
                res = c.reader.fill_buf() => {
                    match res {
                        Ok(&[]) => tracing::warn!("capability register.sock closed (EOF); reconnecting"),
                        Ok(_) => tracing::warn!("capability register.sock unexpected data; reconnecting"),
                        Err(e) => tracing::warn!(error = %e, "capability register.sock read failed; reconnecting"),
                    }
                    lose_counts(&mut active);
                    conn = None;
                    if let Ok(fresh) = connect_and_claim(&register_sock, service_uid, instance, &mut active).await {
                        tracing::info!(slots = active.len(), "capability register.sock reconnected and registered its slots again");
                        conn = Some(fresh);
                    }
                }
            }
        } else {
            tokio::select! {
                cmd = cmd_rx.recv() => {
                    let Some(cmd) = cmd else { return; };
                    let mut retired = None;
                    handle_reg_cmd(&register_sock, service_uid, instance, &mut conn, &mut retired, &mut active, &mut generation, cmd).await;
                    if conn.is_none() && !active.is_empty() {
                        if let Some(fresh) = reconnect_now(&register_sock, service_uid, instance, &mut active, &mut retired).await {
                            tracing::info!(slots = active.len(), "capability register.sock reconnected and registered its slots again immediately");
                            conn = Some(fresh);
                        }
                    }
                    // Nothing to reconnect for (the slots all went, or the connection stands):
                    // a connection retired above is closed here at once.
                    drop(retired);
                }
                _ = tokio::time::sleep(REG_RECONNECT_INTERVAL) => {
                    if let Ok(fresh) = connect_and_claim(&register_sock, service_uid, instance, &mut active).await {
                        tracing::info!(slots = active.len(), "capability register.sock connected and registered its slots again");
                        conn = Some(fresh);
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_reg_cmd(
    register_sock: &PathBuf,
    service_uid: Option<u32>,
    instance: u64,
    conn: &mut Option<RegConn>,
    retired: &mut Option<RegConn>,
    active: &mut BTreeMap<u16, SlotReg>,
    generation: &mut u64,
    cmd: RegCmd,
) {
    match cmd {
        RegCmd::Set { slot, uid, principal, grants, own, reply } => {
            let res = handle_set(
                register_sock,
                service_uid,
                instance,
                conn,
                retired,
                active,
                generation,
                slot,
                uid,
                principal,
                grants,
                own,
            )
            .await;
            let _ = reply.send(res);
        }
        RegCmd::Clear { slot, reply } => {
            let res = handle_clear(register_sock, service_uid, instance, conn, retired, active, slot).await;
            let _ = reply.send(res);
        }
        RegCmd::Counts { slot, reply } => {
            let res = handle_counts(register_sock, service_uid, instance, conn, retired, active, slot).await;
            let _ = reply.send(res);
        }
    }
}

/// Where a renewal's part differs from the one the slot holds (proposal 0016, `R-112`): the first
/// upstream by name, then the first capability, that differs, is missing or is new, as the
/// gateway names it (`upstream <name>`, `capability <name>`); `None` when the definitions are the
/// same. The keys are not compared.
fn definitions_changed(held: &OwnPart, new: &OwnPart) -> Option<String> {
    let empty = serde_json::Map::new();
    for (kind, table) in [("upstream", "upstreams"), ("capability", "capabilities")] {
        let of = |p: &OwnPart| p.0.get(table).and_then(serde_json::Value::as_object).unwrap_or(&empty).clone();
        let (old, now) = (of(held), of(new));
        let names: std::collections::BTreeSet<String> = old.keys().chain(now.keys()).cloned().collect();
        let first = names.into_iter().find(|n| old.get(n) != now.get(n));
        if let Some(name) = first {
            // A name off its rule is not echoed, as the gateway does not echo one.
            let place = format!("{kind} {name}");
            return Some(if own_place_ok(&place) { place } else { format!("{kind} (name)") });
        }
    }
    None
}

/// The error of a change that grants a name of the slot's part while the slot holds no part:
/// refused before anything is sent (HS-206).
pub(crate) const OWN_GRANT_WITHOUT_PART: &str = "a name of the client's is granted and the slot holds no own part";

#[allow(clippy::too_many_arguments)]
async fn handle_set(
    register_sock: &PathBuf,
    service_uid: Option<u32>,
    instance: u64,
    conn: &mut Option<RegConn>,
    retired: &mut Option<RegConn>,
    active: &mut BTreeMap<u16, SlotReg>,
    generation: &mut u64,
    slot: u16,
    uid: u32,
    principal: Principal,
    grants: serde_json::Value,
    own: OwnArg,
) -> Result<u64, SetError> {
    let keys_only = matches!(&own, OwnArg::Keys(_));
    let revoke = matches!(&own, OwnArg::Revoke);
    if keys_only {
        match active.get(&slot) {
            Some(entry) if entry.own.is_none() => return Err(SetError::Other("the guest has no own capabilities".into())),
            None => return Err(SetError::Other("the guest has no capability registration".into())),
            _ => {}
        }
    }
    // A running guest's change of grants sends its retained part. With no
    // registration here (one dropped half-way by an earlier change, whose guest the broker's
    // stop then failed to end), the gateway may hold none, and the change is refused: its caller
    // fails closed.
    if matches!(own, OwnArg::Change(_)) && !active.contains_key(&slot) {
        return Err(SetError::Other("the guest has no capability registration".into()));
    }
    // A revoke drops the part, and its names granted, from the runner's memory before anything
    // else in this call: a reconnect below (the claim and the sets of one), the retry after a
    // dropped write, and the reconnect loop from now on all find the slot without them (`H-63`).
    // Its menu grants go with them (a revoke's grants are empty).
    if matches!(own, OwnArg::Revoke) {
        if let Some(entry) = active.get_mut(&slot) {
            entry.own = None;
            entry.grants = serde_json::json!({});
            entry.own_grants.clear();
        }
    }
    // What the line states, every field of it: the part held after this set, and the part's
    // names granted, each by what the call said and nothing worked out from the grants.
    let held_now = active.get(&slot).and_then(|e| e.own.clone());
    // Whether the call sends a part of its own: the one refusal of a retry
    // that is still answered as the gateway's own (below).
    let sent_own = matches!(&own, OwnArg::Replace(Some(_), _) | OwnArg::Keys(_));
    let (held, mut own_grants) = match own {
        OwnArg::Keep => (held_now, active.get(&slot).map(|e| e.own_grants.clone()).unwrap_or_default()),
        OwnArg::Change(names) => (held_now, names),
        OwnArg::Replace(part, names) => (part, names),
        OwnArg::Keys(part) => {
            let held = held_now.ok_or_else(|| SetError::Other("the guest has no own capabilities".into()))?;
            if let Some(place) = definitions_changed(&held, &part) {
                return Err(SetError::Own { place, word: "changed" });
            }
            (Some(part), active.get(&slot).map(|e| e.own_grants.clone()).unwrap_or_default())
        }
        OwnArg::Revoke => (None, Vec::new()),
    };
    own_grants.sort();
    own_grants.dedup();
    // A name of the client's granted with no part to have it: the line would be refused by the
    // gateway; it is not sent, and nothing of the slot changes (HS-206).
    if held.is_none() && !own_grants.is_empty() {
        return Err(SetError::Other(OWN_GRANT_WITHOUT_PART.into()));
    }
    if conn.is_none() {
        match connect_and_claim(register_sock, service_uid, instance, active).await {
            Ok(c) => *conn = Some(c),
            Err(e) => {
                // F-5(a): fail closed for grants changes, but retain a keys-only renewal: no line
                // went, so the gateway holds the keys the slot holds.
                if !keys_only { active.remove(&slot); }
                return Err(e);
            }
        }
    }
    *generation += 1;
    let gen = *generation;
    let mut entry = SlotReg { slot, uid, generation: gen, counts_lost: active.get(&slot).map_or(revoke, |s| s.counts_lost), principal, grants, own_grants, own: held };
    let mut msg = entry.line();
    // A renewal says so, and the gateway judges it so (proposal 0016, `R-112`). Only this line:
    // a later one (a change's, a reconnect's) states the slot's part as any set does.
    if keys_only {
        msg["renew"] = serde_json::Value::Bool(true);
    }
    let mut retried = false;
    // A renewal whose line may have reached the gateway, its answer lost: from then the slot
    // holds the keys the client sent last, so every later line (a change, a reconnect's) carries
    // them, which is the same line again whichever way the lost answer went; the call still
    // fails (HS-206). A renewal known not to have been taken (not sent, or refused) keeps the
    // keys the slot held.
    let outcome_unknown = |active: &mut BTreeMap<u16, SlotReg>, entry: &SlotReg| {
        if keys_only {
            active.insert(slot, entry.clone());
        }
    };
    let resp = match conn.as_mut().unwrap().roundtrip(&msg).await {
        Ok(r) => r,
        // Over the limit: not sent, so nothing changed and the connection stands. The create
        // or the grants change fails, as for any registration the gateway did not take.
        Err(e) if not_sent(&e) => return Err(SetError::Other(format!("register.sock set: {e}"))),
        Err(first_err) => {
            // F-5(a): a grants change may already have been applied; never restore
            // old, wider grants. Renewals retain the old part for reconnection.
            let existed = active.contains_key(&slot);
            lose_counts(active);
            if existed { entry.counts_lost = true; }
            if !keys_only { active.remove(&slot); }
            if first_err.kind() == io::ErrorKind::TimedOut {
                // F-10: keep per-op deadline bounded on a slow reply instead of retrying.
                // HS-207: the line may have gone and its reply only come late, so the
                // connection itself stands. Retire it rather than close it: never written to
                // or read from again (its late reply would be taken for another line's), held
                // open across the loop's immediate reconnect's claim alone, so the gateway
                // does not clear every slot it still holds — the calls of every other sandbox
                // with them — at its end. This slot has left `active`, so the claim does not
                // name it, and it ends all the same, as today; a renewal's stays, with the keys
                // and the generation it sent (`outcome_unknown`): kept if the line was taken,
                // ended and set anew if not.
                *retired = conn.take();
                outcome_unknown(active, &entry);
                return Err(SetError::Other(format!("register.sock set: {first_err}")));
            }
            *conn = None;
            // Connection dropped just before/during write (e.g. capability service restart):
            // reconnect, register the remaining active slots again, and retry once.
            let mut fresh = match connect_and_claim(register_sock, service_uid, instance, active).await {
                Ok(c) => c,
                Err(e) => {
                    outcome_unknown(active, &entry);
                    return Err(SetError::Other(format!("register.sock write: {first_err}; reconnect: {e}")));
                }
            };
            let r = match fresh.roundtrip(&msg).await {
                Ok(r) => r,
                Err(e) => {
                    // HS-207: a reply that only comes late retires the connection the other
                    // slots were just claimed onto, as above: the loop's immediate reconnect
                    // holds it across its claim, so their calls go on.
                    if e.kind() == io::ErrorKind::TimedOut {
                        *retired = Some(fresh);
                    }
                    outcome_unknown(active, &entry);
                    return Err(SetError::Other(format!("register.sock set: {e}")));
                }
            };
            *conn = Some(fresh);
            retried = true;
            r
        }
    };
    match check_ok(&resp) {
        Ok(()) => {}
        // A refusal of the retry: the slot has left `active` and the service holds nothing for
        // it, so the change is not "nothing changed". Not `Grant` or `Own`, which callers
        // answer as a refused change that leaves the guest as it was: the caller fails closed.
        // The part of a create or a start that sent one is the exception. The gateway judges
        // a `set` whole and touches nothing of a refused one, before or after a retry, so the
        // line that went again was refused as cleanly as the first would have been: nothing is
        // registered, and the call fails either way, with nothing of the guest left running.
        // Its caller is told where and why, as it would have been the first time.
        Err(SetError::Grant { word, .. }) if retried => {
            return Err(SetError::Other(format!("the gateway refused the retried registration: {word}")));
        }
        Err(e @ SetError::Own { .. }) if retried && !sent_own => {
            return Err(SetError::Other(format!("the gateway refused the retried registration: {}", refused_word(&e))));
        }
        Err(e) => return Err(e),
    }
    active.insert(slot, entry);
    Ok(gen)
}

async fn handle_clear(
    register_sock: &PathBuf,
    service_uid: Option<u32>,
    instance: u64,
    conn: &mut Option<RegConn>,
    retired: &mut Option<RegConn>,
    active: &mut BTreeMap<u16, SlotReg>,
    slot: u16,
) -> (BTreeMap<String, CapCounts>, bool) {
    // Remove from local active table immediately so the claim of a reconnect never registers this slot again.
    let previous = active.remove(&slot);
    let had_conn = conn.is_some();
    if conn.is_none() {
        match connect_and_claim(register_sock, service_uid, instance, active).await {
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
            lose_counts(active);
            // HS-207: a reply that only comes late leaves the connection standing for the
            // slots it still holds: retired (never written to or read from again), and closed
            // once the loop's immediate reconnect has had its claim answered or its one
            // attempt has failed. The slot left `active` above, so the claim does not name it
            // and it ends all the same, as today. Any other failure drops at once.
            if e.kind() == io::ErrorKind::TimedOut {
                *retired = conn.take();
            } else {
                *conn = None;
            }
            return (BTreeMap::new(), false);
        }
    };
    if check_ok(&resp).is_err() {
        // F-13: drop the connection on a refused clear so the reconnect's claim clears stale grants
        // instead of leaving them registered on the capability service.
        tracing::warn!(slot, "cap register.sock clear refused; dropping connection");
        lose_counts(active);
        *conn = None;
        return (BTreeMap::new(), false);
    }
    (caps_of(&resp), had_conn && previous.is_some_and(|entry| !entry.counts_lost))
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
    instance: u64,
    conn: &mut Option<RegConn>,
    retired: &mut Option<RegConn>,
    active: &mut BTreeMap<u16, SlotReg>,
    slot: u16,
) -> Option<BTreeMap<String, CapCounts>> {
    if !active.contains_key(&slot) {
        return Some(BTreeMap::new());
    }
    if conn.is_none() {
        match connect_and_claim(register_sock, service_uid, instance, active).await {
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
            lose_counts(active);
            // HS-207: as at a clear, a reply that only comes late retires the connection, so
            // the slots the other sandboxes hold are not cleared with it; the slot stays in
            // `active`, and the claim names it as it is. Any other failure drops at once.
            if e.kind() == io::ErrorKind::TimedOut {
                *retired = conn.take();
            } else {
                *conn = None;
            }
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
    /// Proposal 0016, `R-104`: a capability's supplier is passed on as the gateway says it, and
    /// a count with none (`(others)`, or a gateway from before it was said) is sent without one.
    #[test]
    fn a_capability_s_supplier_is_passed_on_as_the_gateway_says_it() {
        let caps = super::caps_of(&serde_json::json!({"caps": {
            "git.fetch": {"granted": 1, "refused": {}, "supplier": "client"},
            "(others)": {"granted": 0, "refused": {"not_granted": 2}},
        }}));
        assert_eq!(caps["git.fetch"].supplier.as_deref(), Some("client"));
        assert_eq!(caps["(others)"].supplier, None);
        assert_eq!(
            serde_json::to_value(&caps).unwrap(),
            serde_json::json!({"(others)": {"granted": 0, "refused": {"not_granted": 2}}, "git.fetch": {"granted": 1, "refused": {}, "supplier": "client"}})
        );
    }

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

    /// As the gateway (`register.rs`): a `claim` without an unsigned `instance` is refused whole
    /// and changes nothing. Whether the line is one, and the answer to give it.
    fn claim_needs_instance(v: &serde_json::Value) -> bool {
        v["op"] == "claim" && v["instance"].as_u64().is_none()
    }

    fn claim_without_instance() -> serde_json::Value {
        serde_json::json!({ "ok": false, "error": "claim: instance: not an unsigned integer" })
    }

    /// The gateway's refusal of a claim while another runner process holds the registration, as
    /// its code words it (cap-gateway/src/register.rs and table.rs, `ANOTHER_RUNNER`): the runner
    /// has no dependency on the gateway, so a copy here, and in [`ANOTHER_RUNNER`] without `claim: `.
    fn claim_refused_for_another_runner() -> serde_json::Value {
        serde_json::json!({ "ok": false, "error": format!("claim: {ANOTHER_RUNNER}") })
    }

    /// The words of that refusal after `claim: `, as the gateway's `error` ends and the runner's
    /// line carries them.
    const ANOTHER_RUNNER: &str = "another runner holds the registration";

    #[tokio::test]
    async fn registry_set_claim_on_restart_and_clear_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let reg_sock = dir.path().join("register.sock");

        #[derive(Default)]
        struct ServerState {
            slots: BTreeMap<u16, serde_json::Value>,
            ops: Vec<String>,
            /// The `instance` of every claim, as it came: the registry's own, the same on every one.
            instances: Vec<u64>,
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
                                    "claim" => {
                                        // As the gateway: a claim without its `instance` is refused; the
                                        // slots named, as they are, and no other (which process set an
                                        // entry is not kept apart here: every restart empties this table).
                                        if claim_needs_instance(&v) {
                                            claim_without_instance()
                                        } else {
                                            s.instances.push(v["instance"].as_u64().unwrap());
                                            let kept: Vec<(u64, u64)> = v["slots"]
                                                .as_array()
                                                .unwrap()
                                                .iter()
                                                .map(|p| (p[0].as_u64().unwrap(), p[1].as_u64().unwrap()))
                                                .collect();
                                            s.slots.retain(|slot, entry| kept.contains(&(*slot as u64, entry["generation"].as_u64().unwrap())));
                                            serde_json::json!({ "ok": true })
                                        }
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
            .set_menu(0, 920000, principal.clone(), serde_json::json!({"git.push": {}}))
            .await
            .unwrap();
        assert_eq!(gen1, 1);
        assert_eq!(state.lock().unwrap().slots[&0]["generation"], 1);

        // Menu refusal fails loud and does not replace active slot.
        state.lock().unwrap().reject_unknown = true;
        let err = reg
            .set_menu(0, 920000, principal.clone(), serde_json::json!({"bogus.cap": {}}))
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
            assert!(tokio::time::Instant::now() < deadline, "did not register its slots again after restart");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // The claim first, then one set for slot 0, carrying the generation it was set with.
        let ops = state.lock().unwrap().ops.clone();
        assert_eq!(ops.first().map(String::as_str), Some("claim"), "{ops:?}");
        assert!(ops.contains(&"set".to_string()), "{ops:?}");
        assert!(!ops.contains(&"sync".to_string()), "{ops:?}");
        assert_eq!(state.lock().unwrap().slots[&0]["generation"], 1);
        // Each connection's claim carries the registry's `instance`: the same one before the restart
        // and after it, and a number any JSON reader takes exactly.
        let instances = state.lock().unwrap().instances.clone();
        assert!(instances.len() >= 2, "a claim a connection: {instances:?}");
        assert!(instances.iter().all(|i| *i == instances[0] && *i < 1 << 53), "{instances:?}");

        // Clear returns caps counters and removes slot.
        let caps = reg.clear(0).await;
        assert_eq!(caps["git.push"].granted, 2);
        assert_eq!(caps["git.push"].refused["scope"], 1);
        assert!(!state.lock().unwrap().slots.contains_key(&0));

        // Dropping CapRegistry disconnects register.sock -> server wipes remaining slots on EOF.
        reg.set_menu(1, 920001, principal, serde_json::json!({"web.fetch": {}}))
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
                                "claim" if claim_needs_instance(&v) => claim_without_instance(),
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
                .set_menu(0, 920000, principal.clone(), serde_json::json!({"git.push": {}}))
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
        let err = conn.roundtrip(&serde_json::json!({ "op": "claim", "slots": [] })).await.unwrap_err();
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
    async fn a_narrowing_set_that_times_out_fails_closed_on_reconnect() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("reg-timeout.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();

        let slots: Arc<Mutex<BTreeMap<u16, serde_json::Value>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let stall_next_set = Arc::new(AtomicBool::new(false));
        let claim_seen = Arc::new(tokio::sync::Notify::new());

        let (stop_tx, mut stop_rx) = watch::channel(false);
        let slots_srv = Arc::clone(&slots);
        let stall_srv = Arc::clone(&stall_next_set);
        let claim_srv = Arc::clone(&claim_seen);
        let srv = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    _ = stop_rx.changed() => break,
                    r = listener.accept() => r,
                };
                let Ok((stream, _)) = accepted else { break };
                let slots = Arc::clone(&slots_srv);
                let stall = Arc::clone(&stall_srv);
                let notify = Arc::clone(&claim_srv);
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
                            "claim" => {
                                // As the gateway: the slots named, as they are, and no other; a
                                // claim without its `instance` is refused (which process set an
                                // entry is not kept apart here: every restart empties this table).
                                if claim_needs_instance(&v) {
                                    claim_without_instance()
                                } else {
                                    let kept: Vec<(u64, u64)> = v["slots"]
                                        .as_array()
                                        .unwrap()
                                        .iter()
                                        .map(|p| (p[0].as_u64().unwrap(), p[1].as_u64().unwrap()))
                                        .collect();
                                    slots.lock().unwrap().retain(|slot, entry| kept.contains(&(*slot as u64, entry["generation"].as_u64().unwrap())));
                                    notify.notify_waiters();
                                    serde_json::json!({ "ok": true })
                                }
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
        reg.set_menu(0, 920000, principal.clone(), serde_json::json!({ "git.push": {} }))
            .await
            .unwrap();
        assert!(slots.lock().unwrap()[&0]["grants"].get("git.push").is_some());

        // Narrowing `set` times out after REG_REPLY_TIMEOUT (5 s).
        stall_next_set.store(true, Ordering::SeqCst);
        let err = reg
            .set_menu(0, 920000, principal, serde_json::json!({}))
            .await
            .unwrap_err();
        let err = err.to_string();
        assert!(err.contains("timed out"), "{err}");

        // Wait for the registry's reconnect; its claim names no slot, so slot 0 is NOT restored
        // with wider grants, and no set follows for it.
        tokio::time::timeout(Duration::from_secs(3), claim_seen.notified())
            .await
            .expect("registry reconnected and claimed");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !slots.lock().unwrap().contains_key(&0),
            "the claim must fail closed and never restore wider grants after a timed-out narrowing set"
        );

        drop(reg);
        let _ = stop_tx.send(true);
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn refused_clear_drops_connection_and_reconnects_without_slot() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("reg-clear-refuse.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();

        let slots: Arc<Mutex<BTreeMap<u16, serde_json::Value>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let claim_count = Arc::new(AtomicUsize::new(0));
        let claim_seen = Arc::new(tokio::sync::Notify::new());

        let (stop_tx, mut stop_rx) = watch::channel(false);
        let slots_srv = Arc::clone(&slots);
        let claim_count_srv = Arc::clone(&claim_count);
        let claim_notify = Arc::clone(&claim_seen);
        let srv = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    _ = stop_rx.changed() => break,
                    r = listener.accept() => r,
                };
                let Ok((stream, _)) = accepted else { break };
                let slots = Arc::clone(&slots_srv);
                let claim_count = Arc::clone(&claim_count_srv);
                let notify = Arc::clone(&claim_notify);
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
                            "claim" => {
                                // As the gateway: the slots named, as they are, and no other; a
                                // claim without its `instance` is refused (which process set an
                                // entry is not kept apart here: every restart empties this table).
                                if claim_needs_instance(&v) {
                                    claim_without_instance()
                                } else {
                                    let kept: Vec<(u64, u64)> = v["slots"]
                                        .as_array()
                                        .unwrap()
                                        .iter()
                                        .map(|p| (p[0].as_u64().unwrap(), p[1].as_u64().unwrap()))
                                        .collect();
                                    slots.lock().unwrap().retain(|slot, entry| kept.contains(&(*slot as u64, entry["generation"].as_u64().unwrap())));
                                    claim_count.fetch_add(1, Ordering::SeqCst);
                                    notify.notify_waiters();
                                    serde_json::json!({ "ok": true })
                                }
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
        reg.set_menu(0, 920000, principal, serde_json::json!({ "git.push": {} }))
            .await
            .unwrap();
        assert!(slots.lock().unwrap().contains_key(&0));
        let before_claims = claim_count.load(Ordering::SeqCst);

        let (caps, acked) = reg.clear_status(0).await;
        assert!(!acked);
        assert!(caps.is_empty());

        // Refused clear must drop the connection and trigger a reconnect whose claim leaves
        // slot 0 out (it left `active` at the clear), so nothing stale stays under it.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while claim_count.load(Ordering::SeqCst) <= before_claims {
            assert!(tokio::time::Instant::now() < deadline, "did not reconnect and claim after refused clear");
            let _ = tokio::time::timeout(Duration::from_millis(50), claim_seen.notified()).await;
        }
        assert!(!slots.lock().unwrap().contains_key(&0), "the claim after a refused clear must drop slot 0");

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
        let e = reg.set_menu(0, 920000, principal.clone(), serde_json::json!({})).await.unwrap_err().to_string();
        assert!(e.contains("register.sock connect"), "{e}");
        assert!(e.contains(&sock.display().to_string()), "{e}");
        // Something listens, but not as the uid expected.
        let _listener = UnixListener::bind(&sock).unwrap();
        let me = unsafe { libc::geteuid() };
        let reg = CapRegistry::new(sock.clone(), Some(me + 1));
        let e = reg.set_menu(0, 920000, principal, serde_json::json!({})).await.unwrap_err().to_string();
        assert!(e.contains(&format!("peer uid {me} does not match expected {}", me + 1)), "{e}");
    }

    // ---------------------------------------------------------------- the stand-in gateway

    /// A stand-in for the gateway on `register.sock` (crates/cap-gateway/src/register.rs and
    /// table.rs). It judges nothing, but it keeps the table's rules: a connection owns the slots
    /// it set and those a `claim` hands to it, a `claim` keeps a slot only when its slot, its
    /// generation and the `instance` that set it are the claim's own, one without an `instance`
    /// is refused, and one runner process holds the registration at a time ([`standin`]); a
    /// connection's end takes its slots and only those, and a line over the limit ends the
    /// connection unanswered. It writes down every line's op, a connection at a time, and every
    /// claim's line.
    #[derive(Default)]
    struct StandIn {
        /// slot → what is held for it.
        slots: BTreeMap<u16, Entry>,
        /// The `instance` of the connection whose `claim` came last, as the gateway keeps it
        /// beside its active connection: what every `set` it takes is set under.
        active_instance: u64,
        /// The ops of each connection, numbered from 0 and never reset, in the order they came.
        conns: Vec<Vec<String>>,
        /// The claim lines as they came.
        claims: Vec<serde_json::Value>,
        /// The answers written to each connection, in `conns`' order: a reply is an answer
        /// written, after any `slow_from` wait.
        answered: Vec<usize>,
        /// A `claim` is answered with this error in place of ok (a gateway from before the op).
        claim_error: Option<&'static str>,
        /// This many claims are answered as the gateway answers one under another `instance`
        /// while the connection holding the registration has not ended ([`ANOTHER_RUNNER`]): a
        /// restarted runner's first claim, seen before the old process's connection has ended.
        /// Then the rule in [`standin_answer`] alone decides.
        refuse_claims: usize,
        /// A `set` for this slot is refused, with this error.
        refuse_set: Option<(u16, &'static str)>,
        refuse_key: Option<(&'static str, &'static str)>,
        /// On the connection of this number (counted from 0), the line of this number and every
        /// one after it are left unanswered and the connection closes: a drop half-way.
        drop_after: Option<(usize, usize)>,
        /// From the connection of this number (counted from 0) on, every answer waits this
        /// long: a slow gateway, under the reply's own bound.
        slow_from: Option<(usize, Duration)>,
        /// The next line of this op for this slot is read and left unanswered, the connection
        /// standing: a reply that comes only past the runner's bound (HS-207). One line: the
        /// next of that op is answered as ever.
        stall: Option<(&'static str, u16)>,
        /// What happened, in order: `claim <conn>` at every claim line read, `end <conn>` at
        /// every connection's end. What HS-207's tests read the order of.
        events: Vec<String>,
        /// The lines over the limit: the runner must send none.
        over_limit: usize,
        /// The longest line taken.
        longest: usize,
        /// Every `set` line taken, in the order they came.
        sets: Vec<serde_json::Value>,
    }

    /// A slot as the stand-in holds it: as the gateway's record.
    struct Entry {
        generation: u64,
        /// The connection that owns it.
        owner: usize,
        /// The runner process whose `set` wrote it.
        instance: u64,
        /// The line as sent.
        line: serde_json::Value,
    }

    impl StandIn {
        fn held(s: &StandIn) -> Vec<(u16, u64, usize)> {
            s.slots.iter().map(|(slot, e)| (*slot, e.generation, e.owner)).collect()
        }

        /// The `instance` of every claim as it came: an unsigned integer under 2^53, as the
        /// runner sends it.
        fn instances(s: &StandIn) -> Vec<u64> {
            s.claims.iter().map(|c| c["instance"].as_u64().filter(|i| *i < 1 << 53).expect("every claim carries an unsigned integer under 2^53")).collect()
        }
    }

    fn standin_answer(
        s: &mut StandIn,
        holders: &Mutex<BTreeMap<usize, u64>>,
        conn: usize,
        op: &str,
        v: &serde_json::Value,
    ) -> Option<serde_json::Value> {
        if s.drop_after.is_some_and(|(on, at)| conn == on && s.conns[conn].len() >= at) {
            return None;
        }
        match op {
            "claim" => {
                s.claims.push(v.clone());
                s.events.push(format!("claim{conn}"));
                if let Some(e) = s.claim_error {
                    return Some(serde_json::json!({ "ok": false, "error": e }));
                }
                if s.refuse_claims > 0 {
                    s.refuse_claims -= 1;
                    return Some(claim_refused_for_another_runner());
                }
                let Some(instance) = v["instance"].as_u64() else {
                    return Some(claim_without_instance());
                };
                // One runner process at a time: while a connection that has claimed has not ended
                // holds under another instance, a claim is refused whole and changes nothing. The
                // same instance on a second connection is taken: a runner reconnecting.
                if holders.lock().unwrap().values().any(|under| *under != instance) {
                    return Some(claim_refused_for_another_runner());
                }
                // As the gateway: the slots named, as they are, and no other; a slot another
                // instance set goes too, whatever slot and generation it is named by.
                let kept: Vec<(u16, u64)> = v["slots"].as_array().unwrap().iter().map(|p| (p[0].as_u64().unwrap() as u16, p[1].as_u64().unwrap())).collect();
                s.slots.retain(|slot, e| e.instance == instance && kept.contains(&(*slot, e.generation)));
                for e in s.slots.values_mut() {
                    e.owner = conn;
                }
                s.active_instance = instance;
                holders.lock().unwrap().insert(conn, instance);
                Some(serde_json::json!({ "ok": true }))
            }
            "set" => {
                let slot = v["slot"].as_u64().unwrap() as u16;
                assert!(v.get("own").is_some(), "every set states its part");
                s.sets.push(v.clone());
                if let Some((key, error)) = s.refuse_key {
                    if v["own"]["keys"]["search"] == key {
                        return Some(serde_json::json!({ "ok": false, "error": error }));
                    }
                }
                if let Some((bad, e)) = &s.refuse_set {
                    if *bad == slot {
                        return Some(serde_json::json!({ "ok": false, "error": e }));
                    }
                }
                s.slots.insert(slot, Entry { generation: v["generation"].as_u64().unwrap(), owner: conn, instance: s.active_instance, line: v.clone() });
                Some(serde_json::json!({ "ok": true }))
            }
            "clear" => {
                s.slots.remove(&(v["slot"].as_u64().unwrap() as u16));
                Some(serde_json::json!({ "ok": true, "caps": {} }))
            }
            "counts" => Some(serde_json::json!({ "ok": true, "caps": {} })),
            _ => Some(serde_json::json!({ "ok": false, "error": "unknown op" })),
        }
    }

    /// Serves `sock` as the stand-in until `stop` is set, then ends every connection.
    fn standin(sock: &std::path::Path, st: &Arc<Mutex<StandIn>>) -> (watch::Sender<bool>, tokio::task::JoinHandle<()>) {
        let _ = std::fs::remove_file(sock);
        let listener = UnixListener::bind(sock).unwrap();
        let st = Arc::clone(st);
        // This listener's connections that have claimed and not ended, each with the `instance` of
        // its claim: one runner process at a time, as the gateway keeps it per process, here per
        // listener (two stand-ins may share one `StandIn`, on two sockets).
        let holders = Arc::new(Mutex::new(BTreeMap::<usize, u64>::new()));
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    _ = stop_rx.changed() => break,
                    r = listener.accept() => r,
                };
                let Ok((stream, _)) = accepted else { break };
                let st = Arc::clone(&st);
                let holders = Arc::clone(&holders);
                let mut stop = stop_rx.clone();
                tokio::spawn(async move {
                    let conn = {
                        let mut s = st.lock().unwrap();
                        s.conns.push(Vec::new());
                        s.answered.push(0);
                        s.conns.len() - 1
                    };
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
                        let reply = {
                            let Ok(v) = serde_json::from_str::<serde_json::Value>(line.trim()) else { break };
                            let op = v["op"].as_str().unwrap().to_string();
                            let mut s = st.lock().unwrap();
                            if line.len() > LINE_MAX {
                                // As the gateway: the connection ends, and nothing is answered.
                                s.over_limit += 1;
                                break;
                            }
                            s.longest = s.longest.max(line.len());
                            s.conns[conn].push(op.clone());
                            // The stalled line is read and left unanswered, the connection
                            // standing: back to reading, the reply never written.
                            let stalled = s.stall.as_ref().is_some_and(|(want_op, want_slot)| {
                                *want_op == op.as_str() && v["slot"].as_u64() == Some(*want_slot as u64)
                            });
                            if stalled {
                                s.stall = None;
                                continue;
                            }
                            standin_answer(&mut s, &holders, conn, &op, &v)
                        };
                        let Some(reply) = reply else { break };
                        let slow = st.lock().unwrap().slow_from;
                        if let Some((from, each)) = slow {
                            if conn >= from {
                                tokio::time::sleep(each).await;
                            }
                        }
                        let mut out = serde_json::to_vec(&reply).unwrap();
                        out.push(b'\n');
                        if w.write_all(&out).await.is_err() {
                            break;
                        }
                        st.lock().unwrap().answered[conn] += 1;
                    }
                    // The connection's end: its claim, which held the registration, and the slots it
                    // owned, and only those.
                    holders.lock().unwrap().remove(&conn);
                    let mut s = st.lock().unwrap();
                    s.events.push(format!("end{conn}"));
                    s.slots.retain(|_, e| e.owner != conn);
                });
            }
        });
        (stop_tx, task)
    }

    async fn wait_for(what: &str, ok: impl FnMut() -> bool) {
        wait_for_as_long_as(what, Duration::from_secs(5), ok).await;
    }

    async fn wait_for_as_long_as(what: &str, limit: Duration, mut ok: impl FnMut() -> bool) {
        let deadline = tokio::time::Instant::now() + limit;
        while !ok() {
            assert!(tokio::time::Instant::now() < deadline, "{what}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[derive(Clone)]
    struct Sink(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Sink {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// What the registry logs while `f` runs: a default subscriber for this thread, so the
    /// runtime must be a current-thread one, which polls the registry's task on it.
    ///
    /// `SECOND` keeps another subscriber registered (HS-98). With one alone, `tracing` settles
    /// whether anyone wants a call site's lines by asking the thread that logs it first, once for
    /// the whole process: a line first logged by another test's thread while `f` runs would be
    /// cached as wanted by nobody, and be missing here. With two it asks them all.
    async fn logged<F: std::future::Future>(f: F) -> (F::Output, String) {
        static SECOND: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
        SECOND.get_or_init(|| tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default()));
        let out = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&out);
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .without_time()
            .with_target(false)
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(move || Sink(Arc::clone(&sink)))
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        let result = f.await;
        drop(guard);
        let text = String::from_utf8(out.lock().unwrap().clone()).unwrap();
        (result, text)
    }

    /// HS-98: a line another thread logs first, while a capture runs, is still captured here.
    #[tokio::test]
    async fn a_line_first_logged_by_another_thread_is_still_captured() {
        fn line() {
            tracing::warn!("first logged elsewhere");
        }
        let ((), log) = logged(async {
            std::thread::spawn(line).join().unwrap();
            line();
        })
        .await;
        assert_eq!(log.matches("first logged elsewhere").count(), 1, "this thread's alone: {log:?}");
    }

    fn principal(sandbox: &str) -> Principal {
        Principal { client: "agent-a".into(), sandbox: sandbox.into(), session: "s-1".into(), trusted: false }
    }

    /// After a reconnect the runner sends `claim`, naming each active slot by its slot and the
    /// generation it was last set with, and itself by its `instance` (the same number on the
    /// first connection and on the one after the reconnect: a slot the gateway still holds is
    /// kept only under it), then one `set` a slot in slot order, each the line it sends at a
    /// create; and no line is over the limit.
    #[tokio::test]
    async fn after_a_reconnect_it_claims_then_sets_each_slot_once_in_slot_order() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("register.sock");
        let st = Arc::new(Mutex::new(StandIn::default()));
        let (stop_tx, task) = standin(&sock, &st);
        let reg = CapRegistry::new(sock.clone(), Some(crate::linux::euid()));
        // Set out of order, so the order of the sets after the claim is the slots', not the calls'.
        reg.set_menu(2, 920002, principal("sw-2"), serde_json::json!({ "git.push": {} })).await.unwrap();
        reg.set_menu(0, 920000, principal("sw-0"), serde_json::json!({ "git.push": { "limits": { "per_day": 3 } } })).await.unwrap();
        reg.set_menu(1, 920001, principal("sw-1"), serde_json::json!({ "web.fetch": {} })).await.unwrap();
        // A grants change bumps slot 1's generation: the claim names the new one.
        reg.set_menu(1, 920001, principal("sw-1"), serde_json::json!({ "web.fetch": {}, "git.push": {} })).await.unwrap();
        let lines = |s: &StandIn| s.slots.iter().map(|(slot, e)| (*slot, e.line["op"].as_str().unwrap().to_string(), e.line.clone())).collect::<Vec<_>>();
        let (before_held, before_lines) = { let s = st.lock().unwrap(); (StandIn::held(&s), lines(&s)) };
        // The generation is the registry's own count, bumped by every set: 1 for slot 2, 2 for
        // slot 0, 3 then 4 for slot 1's two.
        assert_eq!(before_held, vec![(0, 2, 0), (1, 4, 0), (2, 1, 0)]);
        // The first connection claimed an empty table, then took the four sets.
        assert_eq!(st.lock().unwrap().conns, vec![vec!["claim", "set", "set", "set", "set"]]);

        // The gateway goes away and comes back: a new connection, the claim first, then one set a slot.
        let _ = stop_tx.send(true);
        task.await.unwrap();
        st.lock().unwrap().slots.clear();
        let first = st.lock().unwrap().conns.len();
        let (stop_tx, task) = standin(&sock, &st);
        wait_for("the slots were registered again", || st.lock().unwrap().slots.len() == 3).await;
        {
            let s = st.lock().unwrap();
            assert_eq!(&s.conns[first..], vec![vec!["claim", "set", "set", "set"]], "one connection: the claim, then a set a slot in slot order");
            assert_eq!(s.claims.last().unwrap()["slots"], serde_json::json!([[0, 2], [1, 4], [2, 1]]), "each active slot, with its generation");
            let instances = StandIn::instances(&s);
            assert_eq!(instances.len(), 2, "a claim a connection: the first and the reconnect's");
            assert_eq!(instances[0], instances[1], "the registry's own instance, on both");
            assert_eq!(lines(&s), before_lines, "each the line the runner sends today, generation included");
            assert_eq!(StandIn::held(&s), vec![(0, 2, first), (1, 4, first), (2, 1, first)]);
            assert_eq!(s.over_limit, 0);
            assert!(s.longest <= LINE_MAX);
        }
        drop(reg);
        let _ = stop_tx.send(true);
        task.await.unwrap();
    }

    /// The `instance` is the registry's own, picked when it starts: every claim of one registry
    /// carries the same number, on its first connection and on each one after a reconnect, and two
    /// registries (what two runner processes on one host are) carry different ones. Never a value:
    /// it is random, and only that it is an unsigned integer under 2^53, exact in any JSON reader,
    /// is asserted of it.
    #[tokio::test]
    async fn every_claim_of_one_registry_carries_its_own_instance_and_two_registries_differ() {
        let dir = tempfile::tempdir().unwrap();
        let st = Arc::new(Mutex::new(StandIn::default()));
        let (sock_a, sock_b) = (dir.path().join("register-a.sock"), dir.path().join("register-b.sock"));
        let (stop_a, task_a) = standin(&sock_a, &st);
        let (stop_b, task_b) = standin(&sock_b, &st);
        let a = CapRegistry::new(sock_a.clone(), Some(crate::linux::euid()));
        let b = CapRegistry::new(sock_b.clone(), Some(crate::linux::euid()));
        a.set_menu(0, 920000, principal("sw-0"), serde_json::json!({ "git.push": {} })).await.unwrap();
        b.set_menu(0, 920001, principal("sw-1"), serde_json::json!({ "git.push": {} })).await.unwrap();
        wait_for("both registries claimed", || st.lock().unwrap().claims.len() == 2).await;
        let (a_instance, b_instance) = { let s = st.lock().unwrap(); (s.claims[0]["instance"].as_u64().unwrap(), s.claims[1]["instance"].as_u64().unwrap()) };
        assert_ne!(a_instance, b_instance, "two registries, two instances");
        // A reconnects: its claim carries its own again, and is answered, so its slot is set again.
        let _ = stop_a.send(true);
        task_a.await.unwrap();
        let reconnect = st.lock().unwrap().conns.len();
        let (stop_a, task_a) = standin(&sock_a, &st);
        wait_for("a's slot registered again", || StandIn::held(&st.lock().unwrap()).contains(&(0, 1, reconnect))).await;
        {
            let s = st.lock().unwrap();
            assert_eq!(s.claims.len(), 3, "a claim a connection: {:?}, {:?}, {:?}", s.conns[0], s.conns[1], s.conns[2]);
            let instances = StandIn::instances(&s);
            assert_eq!((instances[0], instances[1], instances[2]), (a_instance, b_instance, a_instance), "each registry's own, the same across its reconnect");
        }
        drop((a, b));
        let _ = stop_a.send(true);
        let _ = stop_b.send(true);
        let _ = task_a.await;
        let _ = task_b.await;
    }

    /// The fault this replaces `sync` for: a slot's grants grow (a feature coming makes one up to
    /// about 48 KiB), and one line holding every running sandbox's slot goes past the gateway's
    /// 256 KiB. The gateway ended the connection and answered nothing; the runner, bounding
    /// nothing, wrote the same line again every 100 ms for ever, and no sandbox was registered.
    /// Six such slots register now: a claim, and a line a sandbox.
    #[tokio::test]
    async fn six_slots_of_48_kib_of_grants_each_all_register_after_a_reconnect() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("register.sock");
        let st = Arc::new(Mutex::new(StandIn::default()));
        let (stop_tx, task) = standin(&sock, &st);
        let reg = CapRegistry::new(sock.clone(), Some(crate::linux::euid()));
        let grants = serde_json::json!({ "git.push": { "scope": { "repos": [format!("acme/{}", "r".repeat(48 * 1024))] } } });
        let one = SlotReg { slot: 0, uid: 920000, generation: 1, counts_lost: false, principal: principal("sw-0"), own_grants: vec![], grants: grants.clone(), own: None }.line();
        let one = serde_json::to_vec(&one).unwrap().len();
        assert!((47 * 1024..=49 * 1024).contains(&one), "one slot is about 48 KiB: {one}");
        assert!(one * 6 > LINE_MAX, "six of them cannot go in one line: the old `sync` could not have carried them");
        for slot in 0..6u16 {
            reg.set_menu(slot, 920000 + u32::from(slot), principal(&format!("sw-{slot}")), grants.clone()).await.unwrap();
        }
        assert_eq!(st.lock().unwrap().slots.len(), 6, "a line a sandbox fits the first time");

        // The gateway restarts: the whole table must come back, six slots of it.
        let _ = stop_tx.send(true);
        task.await.unwrap();
        st.lock().unwrap().slots.clear();
        let first = st.lock().unwrap().conns.len();
        let (stop_tx, task) = standin(&sock, &st);
        wait_for("all six registered again", || st.lock().unwrap().slots.len() == 6).await;
        {
            let s = st.lock().unwrap();
            assert_eq!(&s.conns[first..], vec![vec!["claim", "set", "set", "set", "set", "set", "set"]], "one connection, and nothing over the limit");
            assert_eq!(s.claims.last().unwrap()["slots"].as_array().unwrap().len(), 6);
            assert_eq!(s.over_limit, 0, "no line over the limit was written");
            assert!(s.longest <= LINE_MAX);
            assert!(s.slots.keys().copied().eq(0..6));
        }
        drop(reg);
        let _ = stop_tx.send(true);
        task.await.unwrap();
    }

    /// A `set` the gateway refuses after the claim is that slot's affair alone: logged by slot and
    /// the gateway's word (never the grants' values), cleared at the gateway so nothing stale
    /// stays under the slot, kept in the runner's map (the next reconnect asks for it again), and
    /// the other slots' sets go on.
    #[tokio::test]
    async fn a_refused_set_after_the_claim_is_logged_cleared_and_stops_no_other_slot() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("register.sock");
        let st = Arc::new(Mutex::new(StandIn::default()));
        let (stop_tx, task) = standin(&sock, &st);
        let reg = CapRegistry::new(sock.clone(), Some(crate::linux::euid()));
        let grants = serde_json::json!({ "git.push": { "scope": { "repos": ["acme/secret-scope-value"] } } });
        for slot in 0..3u16 {
            reg.set_menu(slot, 920000 + u32::from(slot), principal(&format!("sw-{slot}")), grants.clone()).await.unwrap();
        }
        assert_eq!(st.lock().unwrap().slots.len(), 3);

        // The gateway restarts with its menu tightened: slot 1's set is refused whole this time.
        let _ = stop_tx.send(true);
        task.await.unwrap();
        st.lock().unwrap().slots.clear();
        st.lock().unwrap().refuse_set = Some((1, "grant git.push: over_ceiling"));
        let first = st.lock().unwrap().conns.len();
        let (stop_tx, task) = standin(&sock, &st);
        let ((), log) = logged(async {
            wait_for("slots 0 and 2 registered again, 1 cleared", || StandIn::held(&st.lock().unwrap()) == vec![(0, 1, first), (2, 3, first)]).await;
        })
        .await;
        // Slot 0's set, slot 1's (refused) and its clear, slot 2's set.
        assert_eq!(&st.lock().unwrap().conns[first..], vec![vec!["claim", "set", "set", "clear", "set"]], "the refused slot is cleared, and the next goes on");
        assert_eq!(st.lock().unwrap().claims.last().unwrap()["slots"], serde_json::json!([[0, 1], [1, 2], [2, 3]]));
        // The operator's line, pinned whole: the fixed text, the slot and the gateway's closed
        // word, and no other field (not the grant's name, scope or value).
        assert_eq!(refused_slot_lines(&log), vec![refused_slot_line(1, "over_ceiling")], "{log}");
        assert!(!log.contains("secret-scope-value") && !log.contains("acme"), "never a grant's value: {log}");

        // The entry stayed in the runner's map: the next reconnect claims it again, and its set is
        // refused and cleared again, the others registering.
        let _ = stop_tx.send(true);
        task.await.unwrap();
        st.lock().unwrap().slots.clear();
        let second = st.lock().unwrap().conns.len();
        let (stop_tx, task) = standin(&sock, &st);
        let ((), log) = logged(async {
            wait_for("registered again", || StandIn::held(&st.lock().unwrap()) == vec![(0, 1, second), (2, 3, second)]).await;
        })
        .await;
        assert_eq!(&st.lock().unwrap().conns[second..], vec![vec!["claim", "set", "set", "clear", "set"]]);
        assert_eq!(refused_slot_lines(&log), vec![refused_slot_line(1, "over_ceiling")], "the same line again: {log}");
        drop(reg);
        let _ = stop_tx.send(true);
        task.await.unwrap();
    }

    /// The operator's line for a slot refused after the claim, among the log's lines.
    fn refused_slot_lines(log: &str) -> Vec<String> {
        log.lines().filter(|l| l.contains(SLOT_REFUSED_AFTER_CLAIM)).map(str::to_owned).collect()
    }

    /// What the runner's `fmt` layer writes for it (the test's subscriber without time and
    /// target): level, text, and the two fields and no other.
    fn refused_slot_line(slot: u16, word: &str) -> String {
        format!("ERROR {SLOT_REFUSED_AFTER_CLAIM} slot={slot} word={word:?}")
    }

    /// The line's text and fields are fixed, and the word is closed whatever the gateway said
    /// or the runner did not send.
    #[test]
    fn the_refused_slot_line_is_one_text_two_fields_and_a_closed_word() {
        assert_eq!(SLOT_REFUSED_AFTER_CLAIM, "capability register.sock: a slot's registration was refused after the claim; the slot is cleared, and asked for again at the next reconnect");
        let word = |e: &SetError| refused_word(e).to_string();
        for w in GRANT_WORDS {
            assert_eq!(word(&SetError::Grant { grant: "git.push".into(), word: w }), *w);
            assert_eq!(word(&SetError::Other(format!("the gateway refused the registration: {w}"))), *w);
        }
        assert_eq!(word(&SetError::Other("the gateway refused the registration: refused".into())), "refused");
        // A plain word that is not one of the closed set is not passed on, whatever it is:
        // the gateway's other refusals (`stale connection`, `principal`, `uid`, `unknown op`)
        // and anything a reply's `error` might hold.
        for other in ["connection", "principal", "uid", "op", "secretvalue", "s3cr3t_token_abc"] {
            assert_eq!(word(&SetError::Other(format!("the gateway refused the registration: {other}"))), "refused", "{other}");
        }
        assert_eq!(word(&SetError::Other("register.sock unexpected reply".into())), "refused");
        assert_eq!(word(&SetError::Other("register.sock set: timed out".into())), "refused", "nothing of any other error is quoted");
        assert_eq!(WORD_LINE_TOO_LONG, "line_too_long");
        for w in GRANT_WORDS.iter().copied().chain(["refused", WORD_LINE_TOO_LONG]) {
            assert!(w.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'), "{w}");
        }
    }

    /// A connection that drops half-way through the sequence fails it whole: the runner starts
    /// again from the claim on a new connection, and never takes a prefix for a finished one.
    #[tokio::test]
    async fn a_drop_half_way_through_the_sequence_starts_again_from_the_claim() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("register.sock");
        let st = Arc::new(Mutex::new(StandIn::default()));
        let (stop_tx, task) = standin(&sock, &st);
        let reg = CapRegistry::new(sock.clone(), Some(crate::linux::euid()));
        for slot in 0..2u16 {
            reg.set_menu(slot, 920000 + u32::from(slot), principal(&format!("sw-{slot}")), serde_json::json!({ "git.push": {} })).await.unwrap();
        }

        // The gateway restarts, and the first connection that claims it drops after the claim is
        // answered: the first set is left unanswered.
        let _ = stop_tx.send(true);
        task.await.unwrap();
        st.lock().unwrap().slots.clear();
        let first = st.lock().unwrap().conns.len();
        st.lock().unwrap().drop_after = Some((first, 2));
        let (stop_tx, task) = standin(&sock, &st);
        wait_for("both slots registered again on a connection of their own", || StandIn::held(&st.lock().unwrap()) == vec![(0, 1, first + 1), (1, 2, first + 1)]).await;
        {
            let s = st.lock().unwrap();
            assert_eq!(&s.conns[first..], vec![vec!["claim", "set"], vec!["claim", "set", "set"]], "the dropped one is not taken as done: the next starts from the claim");
            assert_eq!(s.claims.last().unwrap()["slots"], serde_json::json!([[0, 1], [1, 2]]));
            assert_eq!(s.over_limit, 0);
        }
        drop(reg);
        let _ = stop_tx.send(true);
        task.await.unwrap();
    }

    /// The sequence has no bound of its own, only each round trip's: a gateway that answers
    /// every line in time, a second where the bound is five, is let finish however many slots
    /// there are. Six slots and a claim are seven seconds together, over the bound a round trip
    /// has, and all six register on the one connection (no reconnect, nothing failed). Takes
    /// the seven seconds it measures.
    #[tokio::test]
    async fn timely_replies_that_take_long_over_all_still_complete_the_sequence() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("register.sock");
        let st = Arc::new(Mutex::new(StandIn::default()));
        let (stop_tx, task) = standin(&sock, &st);
        let reg = CapRegistry::new(sock.clone(), Some(crate::linux::euid()));
        for slot in 0..6u16 {
            reg.set_menu(slot, 920000 + u32::from(slot), principal(&format!("sw-{slot}")), serde_json::json!({ "git.push": {} })).await.unwrap();
        }

        // The gateway restarts, and from then on answers every line a second after it came:
        // timely (under REG_REPLY_TIMEOUT each), and seven seconds for the claim and six sets.
        let _ = stop_tx.send(true);
        task.await.unwrap();
        st.lock().unwrap().slots.clear();
        let first = st.lock().unwrap().conns.len();
        st.lock().unwrap().slow_from = Some((first, Duration::from_secs(1)));
        let (stop_tx, task) = standin(&sock, &st);
        let started = std::time::Instant::now();
        let ((), log) = logged(async {
            // The stand-in records a set as it reads it, a second before it answers: the sixth
            // comes six seconds in, where a bound of five over the whole would have cut the
            // sequence; its answer is the seventh, and then the connection counts as made.
            wait_for_as_long_as("all six slots registered again", Duration::from_secs(12), || {
                StandIn::held(&st.lock().unwrap()) == (0..6u16).map(|slot| (slot, u64::from(slot) + 1, first)).collect::<Vec<_>>()
            })
            .await;
            assert!(started.elapsed() >= Duration::from_secs(6), "the sequence went on past five seconds: {:?}", started.elapsed());
            wait_for_as_long_as("the sixth set answered", Duration::from_secs(12), || st.lock().unwrap().answered[first] == 7).await;
        })
        .await;
        assert!(!log.contains("failed half-way"), "{log}");
        // The runner took that connection as made: the next registry operation goes out on it,
        // and no other connection is opened.
        let counts = reg.counts(0).await;
        assert!(counts.is_some(), "answered on the established connection");
        {
            let s = st.lock().unwrap();
            assert_eq!(&s.conns[first..], vec![vec!["claim", "set", "set", "set", "set", "set", "set", "counts"]], "one connection: the claim, six sets and the counts, each answered");
            assert_eq!(s.answered[first], 8);
            assert_eq!(s.claims.last().unwrap()["slots"], serde_json::json!([[0, 1], [1, 2], [2, 3], [3, 4], [4, 5], [5, 6]]));
        }
        drop(reg);
        let _ = stop_tx.send(true);
        task.await.unwrap();
    }

    /// A gateway from before the op answers `unknown op` to the claim: the runner logs it,
    /// registers nothing, and keeps retrying from the claim. (The two are deployed together; a
    /// mixed pair fails closed, and is visible.)
    #[tokio::test]
    async fn an_unknown_op_for_the_claim_registers_nothing_and_keeps_retrying() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("register.sock");
        let st = Arc::new(Mutex::new(StandIn { claim_error: Some("unknown op"), ..Default::default() }));
        let (_stop_tx, task) = standin(&sock, &st);
        let reg = CapRegistry::new(sock.clone(), Some(crate::linux::euid()));
        let (err, log) = logged(async {
            reg.set_menu(0, 920000, principal("sw-0"), serde_json::json!({ "git.push": {} })).await.unwrap_err()
        })
        .await;
        assert!(err.to_string().contains("unknown op"), "{err}");
        assert!(log.contains("the gateway refused the claim: unknown op"), "{log}");
        // It keeps retrying, every REG_RECONNECT_INTERVAL, and never a set.
        wait_for("kept retrying the claim", || st.lock().unwrap().conns.len() >= 4).await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        let s = st.lock().unwrap();
        assert!(s.conns.iter().all(|ops| ops == &vec!["claim"]), "a claim alone on every connection: {:?}", s.conns);
        assert!(s.slots.is_empty(), "nothing is registered");
        drop(reg);
        task.abort();
    }

    /// The runner's line for a refused claim: one text, and one field, `error`.
    const CLAIM_REFUSED: &str = "capability register.sock: the claim was refused; registering nothing";

    /// The runner's lines for a refused claim, among the log's lines.
    fn refused_claim_lines(log: &str) -> Vec<String> {
        log.lines().filter(|l| l.contains(CLAIM_REFUSED)).map(str::to_owned).collect()
    }

    /// What the runner's `fmt` layer writes for it (the test's subscriber, without time and
    /// target): the level, the text, and `error`, the gateway's words whole and nothing else of
    /// the reply. No list in the runner narrows those words ([`refused`] passes on the gateway's
    /// own when they are plain ones); this refusal's are, and they are the gateway's closed
    /// phrase. Pinned: changing the line is an operator-visible change. (The layer writes the
    /// level right-aligned in five characters, so a space comes before `WARN`.)
    fn refused_claim_line() -> String {
        format!(" WARN {CLAIM_REFUSED} error=the gateway refused the claim: claim: {ANOTHER_RUNNER}")
    }

    /// Two registries on one gateway, which is two runner processes (a fault already). Every
    /// runner numbers its slots from the same base, so the gateway holds one runner at a time
    /// (docs/cap.md, *One runner at a time*), and the stand-in keeps that rule: while A's
    /// connection stands, B's claim is refused. The runner takes it as any refused claim: the
    /// line is logged, with the gateway's words alone and never a grant's value or a principal's
    /// field; B's `set` (a create) fails as any registration the gateway did not take, and no
    /// `set` follows a refused claim, so nothing of B's is registered while B's loop tries again,
    /// a connection a try. A's process ends: its connection's end frees the registration, B's
    /// next claim is taken, and B's `set` then sets its slot.
    #[tokio::test]
    async fn a_second_registry_registers_nothing_until_the_first_has_ended_and_is_then_let_in() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("register.sock");
        let st = Arc::new(Mutex::new(StandIn::default()));
        let (_stop_tx, task) = standin(&sock, &st);
        let grants = serde_json::json!({ "git.push": { "scope": { "repos": ["acme/secret-scope-value"] } } });
        // Runner A holds the registration, a slot of its own registered.
        let mut a = Some(CapRegistry::new(sock.clone(), Some(crate::linux::euid())));
        a.as_ref().unwrap().set_menu(0, 920000, principal("sw-a"), grants.clone()).await.unwrap();
        assert_eq!(StandIn::held(&st.lock().unwrap()), vec![(0, 1, 0)]);
        // Runner B: another registry, which is another process as far as the gateway can tell.
        let b = CapRegistry::new(sock.clone(), Some(crate::linux::euid()));
        let ((first, second), log) = logged(async {
            let first = b.set_menu(0, 920001, principal("sw-b"), grants.clone()).await.map(|_| ());
            // B's loop keeps trying: a connection a try, every one refused.
            wait_for("B tried again and again", || st.lock().unwrap().conns.len() >= 5).await;
            // A's process ends: its connection's end is seen, and with it B's claim is taken.
            drop(a.take());
            wait_for("A's slot went with its connection", || st.lock().unwrap().slots.is_empty()).await;
            let second = b.set_menu(0, 920001, principal("sw-b"), grants).await;
            (first, second)
        })
        .await;
        assert_eq!(first.unwrap_err().to_string(), format!("the gateway refused the claim: claim: {ANOTHER_RUNNER}"), "the create fails, as for any registration the gateway did not take");
        assert_eq!(second.unwrap(), 1, "taken: the first set B ever had");
        {
            let s = st.lock().unwrap();
            assert_eq!(s.conns[0], vec!["claim", "set"], "A's connection");
            let last = s.conns.len() - 1;
            assert!(s.conns[1..last].iter().all(|ops| ops == &vec!["claim"]), "a claim alone on each of B's refused connections, no set among them: {:?}", s.conns);
            assert_eq!(&s.conns[last][..2], &["claim", "set"], "the claim taken, then B's set, on one connection");
            assert_eq!(StandIn::held(&s), vec![(0, 1, last)], "A's slot went with A's connection, and B's is set under B's");
            let instances = StandIn::instances(&s);
            assert_ne!(instances[0], instances[1], "two registries, two instances");
            assert!(instances[1..].iter().all(|i| *i == instances[1]), "B's own instance on every try: {instances:?}");
        }
        // Every refused try logged the one line, the gateway's closed phrase in `error` and
        // nothing else of the reply; never a grant's value, never a principal's field, and no
        // slot refused (none was set before the claim was taken).
        let lines = refused_claim_lines(&log);
        assert!(lines.len() >= 2, "the registry's first try and the set's, at least: {log}");
        assert!(lines.iter().all(|l| l == &refused_claim_line()), "{log}");
        assert!(!log.contains("secret-scope-value") && !log.contains("acme") && !log.contains("sw-b"), "never a grant's value or a principal's field: {log}");
        assert_eq!(refused_slot_lines(&log), Vec::<String>::new(), "{log}");
        drop((a, b));
        task.abort();
    }

    /// What a runner restart looks like (docs/cap.md, *One runner at a time*): the gateway may
    /// see the new process's first claim before the old connection's end. Two slots are
    /// registered; the gateway comes back and refuses two claims as for another runner. On each
    /// the runner logs the line and sets nothing; the third connection's claim is taken, and
    /// both slots are set, each the line the runner sends at a create. A refused claim or two,
    /// then taken.
    #[tokio::test]
    async fn after_a_restart_a_refused_claim_or_two_then_the_claim_is_taken_and_the_slots_set() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("register.sock");
        let st = Arc::new(Mutex::new(StandIn::default()));
        let (stop_tx, task) = standin(&sock, &st);
        let reg = CapRegistry::new(sock.clone(), Some(crate::linux::euid()));
        for slot in 0..2u16 {
            reg.set_menu(slot, 920000 + u32::from(slot), principal(&format!("sw-{slot}")), serde_json::json!({ "git.push": {} })).await.unwrap();
        }
        assert_eq!(StandIn::held(&st.lock().unwrap()), vec![(0, 1, 0), (1, 2, 0)]);

        // The gateway goes away and comes back; its first two claims are answered as the gateway
        // answers one while the old connection has not ended.
        let _ = stop_tx.send(true);
        task.await.unwrap();
        st.lock().unwrap().slots.clear();
        let first = st.lock().unwrap().conns.len();
        st.lock().unwrap().refuse_claims = 2;
        let (stop_tx, task) = standin(&sock, &st);
        let ((), log) = logged(async {
            wait_for("both slots registered again", || StandIn::held(&st.lock().unwrap()) == vec![(0, 1, first + 2), (1, 2, first + 2)]).await;
        })
        .await;
        {
            let s = st.lock().unwrap();
            assert_eq!(&s.conns[first..], vec![vec!["claim"], vec!["claim"], vec!["claim", "set", "set"]], "a refused claim or two, a connection each and no set on them; then the claim taken, and a set a slot");
            assert_eq!(s.claims.last().unwrap()["slots"], serde_json::json!([[0, 1], [1, 2]]), "each active slot, with its generation, as after any reconnect");
            assert_eq!(s.over_limit, 0);
        }
        assert_eq!(refused_claim_lines(&log), vec![refused_claim_line(), refused_claim_line()], "{log}");
        assert_eq!(refused_slot_lines(&log), Vec::<String>::new(), "no slot was refused: none was set before the claim was taken: {log}");
        drop(reg);
        let _ = stop_tx.send(true);
        task.await.unwrap();
    }

    /// An ordinary `set` over the limit is not sent, and the caller is told: the create or the
    /// grants change fails. The connection stands, and nothing changed at the gateway.
    #[tokio::test]
    async fn an_ordinary_set_over_the_limit_is_not_sent_and_fails_the_call() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("register.sock");
        let st = Arc::new(Mutex::new(StandIn::default()));
        let (_stop_tx, task) = standin(&sock, &st);
        let reg = CapRegistry::new(sock.clone(), Some(crate::linux::euid()));
        reg.set_menu(0, 920000, principal("sw-0"), serde_json::json!({ "git.push": {} })).await.unwrap();
        let huge = serde_json::json!({ "git.push": { "scope": { "repos": [format!("acme/{}", "r".repeat(LINE_MAX))] } } });
        let err = reg.set_menu(0, 920000, principal("sw-0"), huge).await.unwrap_err();
        assert!(matches!(err, SetError::Other(_)), "{err:?}");
        assert!(err.to_string().contains("not sent") && err.to_string().contains("256 KiB"), "{err}");
        // The connection stands: the next set goes out on it, and the refused one was never written.
        reg.set_menu(1, 920001, principal("sw-1"), serde_json::json!({})).await.unwrap();
        let s = st.lock().unwrap();
        assert_eq!(s.conns, vec![vec!["claim", "set", "set"]]);
        assert_eq!(StandIn::held(&s), vec![(0, 1, 0), (1, 3, 0)], "slot 0 as it was, and the new one (the unsent set took a generation of its own, as any set)");
        assert_eq!(s.over_limit, 0);
        drop(reg);
        task.abort();
    }

    /// A `set` of the sequence over the limit (an entry the limit no longer takes) is treated as
    /// a refused one: logged, cleared, and the sequence goes on.
    #[tokio::test]
    async fn a_set_of_the_sequence_over_the_limit_is_cleared_and_the_sequence_goes_on() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("register.sock");
        let st = Arc::new(Mutex::new(StandIn::default()));
        let (_stop_tx, task) = standin(&sock, &st);
        let huge = serde_json::json!({ "git.push": { "scope": { "repos": [format!("acme/{}", "r".repeat(LINE_MAX))] } } });
        let mut active = BTreeMap::new();
        active.insert(0, SlotReg { slot: 0, uid: 920000, generation: 1, counts_lost: false, principal: principal("sw-0"), own_grants: vec![], grants: huge, own: None });
        active.insert(1, SlotReg { slot: 1, uid: 920001, generation: 4, counts_lost: false, principal: principal("sw-1"), own_grants: vec![], grants: serde_json::json!({ "git.push": {} }), own: None });
        let (res, log) = logged(async { connect_and_claim(&sock, Some(crate::linux::euid()), 7, &mut active).await }).await;
        assert!(res.is_ok(), "the sequence finished");
        let s = st.lock().unwrap();
        assert_eq!(s.conns, vec![vec!["claim", "clear", "set"]], "the oversized set is not sent; its slot is cleared, and the next goes on");
        assert_eq!(s.claims[0]["slots"], serde_json::json!([[0, 1], [1, 4]]));
        assert_eq!(s.claims[0]["instance"], 7, "the instance it was given");
        assert_eq!(StandIn::held(&s), vec![(1, 4, 0)]);
        assert_eq!(s.over_limit, 0);
        // The same line, with the runner's own word in the gateway's place: no byte count in it.
        assert_eq!(refused_slot_lines(&log), vec![refused_slot_line(0, WORD_LINE_TOO_LONG)], "{log}");
        drop(res);
        task.abort();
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

    /// The runner has no dependency on the gateway crate: its closed words for a refused own part
    /// are a copy ([`OWN_WORDS`]), and this reads the gateway's source and holds the two together,
    /// with the three shapes its `Refused` is worded in and the menu's rule for a plain name (a
    /// capability's name is the broker's rule, as [`grant_name_ok`] copies it). When the gateway
    /// changes any of them, this fails before the runner passes on a form of its own invention.
    #[test]
    fn own_words_and_forms_are_the_gateway_s_own() {
        let src = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates/cap-gateway/src/own.rs")).expect("the gateway's source is in the workspace");
        let mut consts = std::collections::BTreeMap::new();
        for line in src.lines() {
            let line = line.trim();
            if let Some((name, value)) = line.strip_prefix("pub const ").and_then(|l| l.split_once(": &str = ")) {
                let value = value.trim().trim_end_matches(';').trim_matches('"');
                consts.insert(name.trim().to_string(), value.to_string());
            }
        }
        let words_line = src.lines().map(str::trim).find(|l| l.starts_with("pub const WORDS: ")).expect("the gateway's WORDS");
        let list = words_line.rsplit_once('[').unwrap().1.trim_end_matches("];");
        let gateway: Vec<&str> = list.split(',').map(|w| consts[w.trim()].as_str()).collect();
        let mut mine = OWN_WORDS.to_vec();
        mine.sort();
        let mut theirs = gateway.clone();
        theirs.sort();
        assert_eq!(mine, theirs, "OWN_WORDS is a copy of the gateway's own::WORDS");
        assert!(OWN_WORDS.contains(&"socket"));
        for shape in ["own: part: {word}", "own: {kind} {name}: {word}", "own: {kind} (name): {word}"] {
            assert!(src.contains(&format!("\"{shape}\"")), "the gateway words a refusal as `{shape}` no more");
        }
        assert!(src.contains("Refused::of(\"key\", \"\", false, BAD_DEFINITION)"), "an unnamed key's refusal is `(name)`'s");
        let plain = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates/cap-gateway/src/config.rs")).unwrap();
        assert!(plain.contains("pub(crate) fn valid_plain_name(") && plain.contains("matches!(c, b'_' | b'-')"), "the menu's rule for a plain name is copied as plain_name_ok");
        for (s, ok) in [("search", true), ("a-b_2", true), ("", false), ("Search", false), ("own.x", false), ("a.b", false), ("-a", false), ("-", false), ("(name)", false), (&"a".repeat(64), true), (&"a".repeat(65), false)] {
            assert_eq!(plain_name_ok(s), ok, "{s:?}");
        }
        for (s, ok) in [("part", true), ("upstream search", true), ("key (name)", true), ("upstream (name)", true), ("capability own.x", true), ("capability (name)", true), ("capability own.x.y", true), ("key search", true),
            ("", false), ("Part", false), ("part ", false), ("part: untrusted", false), ("upstream", false), ("upstream ", false), ("upstream Search", false), ("upstream own.x", false), ("key a.b", false), ("capability git.push", true), ("capability Own.X", false), ("capability (name): x", false), ("principal", false), ("upstream (name)", true), ("credential search", false), ("upstream  search", false), ("part part", false)] {
            assert_eq!(own_place_ok(s), ok, "{s:?}");
        }
    }

    /// The gateway's refusal of a part is kept apart (where and its closed word) only in its
    /// closed forms; any other answer that speaks of a part is the one fixed refusal
    /// ([`REFUSED`]); and `Display` and the refused-slot line carry the word alone, never the
    /// place with a name in it on a line of the runner's own (the place is the caller's alone).
    #[test]
    fn a_gateway_refusal_of_a_part_is_kept_apart_only_in_its_closed_forms() {
        let refused = |e: &str| check_ok(&serde_json::json!({ "ok": false, "error": e })).unwrap_err();
        for w in OWN_WORDS {
            let e = refused(&format!("own: capability own.x: {w}"));
            assert_eq!(e, SetError::Own { place: "capability own.x".into(), word: w }, "{w}");
            assert_eq!(e.to_string(), format!("the gateway refused the registration: {w}"), "the word alone");
            assert_eq!(refused_word(&e), *w);
            assert_eq!(refused(&format!("own: part: {w}")), SetError::Own { place: "part".into(), word: w });
            assert_eq!(refused(&format!("own: upstream search: {w}")), SetError::Own { place: "upstream search".into(), word: w });
            assert_eq!(refused(&format!("own: key (name): {w}")), SetError::Own { place: "key (name)".into(), word: w });
        }
        // Outside the forms: the one fixed refusal, the same for all of them. Nothing of the
        // place is passed on, and nothing of the word either: a last word that is merely plain
        // (`s3cr3t`) is not the gateway's closed word, and may be a definition's own text.
        for odd in [
            "own: capability own.x: s3cr3t",
            "own: weird",
            "own: capability Own.X: per_day",
            "own: upstream Search: no_key",
            "own: capability own.x: bad: per_day",
            "own: capability : per_day",
            "own: capability own.x: ",
            "own: ",
            "own:",
            "own: part: Sec-ret",
            "own: key (name): ",
            "own:capability own.x: per_day",
        ] {
            let e = refused(odd);
            assert_eq!(e, SetError::Other(REFUSED.to_string()), "{odd:?}");
            assert_eq!(refused_word(&e), "refused", "{odd:?}");
            assert_eq!(refused(odd).to_string(), REFUSED, "{odd:?}");
        }
        // A grant's refusal is as before: a plain last word that is no closed one is the word.
        assert_eq!(refused("grant x: not_a_word").to_string(), "the gateway refused the registration: not_a_word");
        assert_eq!(REFUSED, "the gateway refused the registration: refused");
        // The word alone on the runner's own lines.
        let e = SetError::Own { place: "capability own.search.query".into(), word: "per_day" };
        assert_eq!(WORD_LINE_TOO_LONG, "line_too_long");
        assert!(refused_slot_line(0, WORD_LINE_TOO_LONG).ends_with("line_too_long\""), "the slot and the word alone");
        assert_eq!(e.to_string(), "the gateway refused the registration: per_day");
    }

    /// HS-204: each of the five `over_` words a gateway reply may end with, on a capability
    /// named as the menu's rule takes it, is an own refusal carrying that word; a plain word
    /// that is none of the closed ones is still the one generic refusal.
    #[test]
    fn each_over_word_is_an_own_refusal_and_an_unknown_word_is_generic() {
        for word in ["over_per_minute", "over_concurrent", "over_body_max_bytes", "over_response_max_bytes", "over_max_secs"] {
            let e = check_ok(&serde_json::json!({ "ok": false, "error": format!("own: capability notes: {word}") })).unwrap_err();
            assert_eq!(e, SetError::Own { place: "capability notes".into(), word }, "{word}");
            assert_eq!(e.to_string(), format!("the gateway refused the registration: {word}"), "the word alone: {word}");
            assert_eq!(refused_word(&e), word, "{word}");
        }
        // An unknown word is no own refusal: the one fixed refusal, nothing passed on.
        for odd in ["own: capability notes: over_per_hour", "own: capability notes: over"] {
            let e = check_ok(&serde_json::json!({ "ok": false, "error": odd })).unwrap_err();
            assert_eq!(e, SetError::Other(REFUSED.to_string()), "{odd:?}");
            assert_eq!(refused_word(&e), "refused", "{odd:?}");
        }
    }

    /// A reply that speaks of a part (`own: …`) is never the gateway's answer to a `claim` or
    /// to a `clear`, and is not passed on as one: `refused`, where its plain words would have
    /// gone ([`refused`]).
    #[test]
    fn a_claim_or_clear_answer_that_speaks_of_a_part_is_not_passed_on() {
        for what in ["claim", "clear after a refused set"] {
            for e in ["own: capability own.x: s3cr3t", "own: weird", "own: capability own.x: per_day", "own: ", "own:"] {
                let e = refused(what, &serde_json::json!({ "ok": false, "error": e }));
                assert_eq!(e.to_string(), format!("the gateway refused the {what}: refused"), "{e:?}");
                assert_eq!(refused_word(&e), "refused");
            }
            assert_eq!(refused(what, &serde_json::json!({ "ok": false, "error": "unknown op" })).to_string(), format!("the gateway refused the {what}: unknown op"), "its plain words still go on");
        }
    }

    /// An answer about a part outside the gateway's closed forms is the one fixed refusal, and
    /// it leaves nothing of itself anywhere: not in the error's `Display`, nor its `Debug`, nor
    /// in a log. A last word that is plain (`s3cr3t`) is not passed on as the word, as it was,
    /// and no other text is either, a line break in it. In the sequence of a reconnect the
    /// operator's line carries the slot and `refused` alone.
    #[tokio::test]
    async fn a_refusal_of_a_part_outside_the_forms_leaves_nothing_of_itself_anywhere() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("register.sock");
        let st = Arc::new(Mutex::new(StandIn::default()));
        let (stop_tx, task) = standin(&sock, &st);
        let reg = CapRegistry::new(sock.clone(), Some(crate::linux::euid()));
        let part = own_part_for_test("k9");
        // What no line of the runner's may hold: the word that is merely plain, the part's own
        // marks, a place's text, a forged line, a quote and a character out of ASCII.
        const MARKS: [&str; 10] = ["s3cr3t", "OWNPART-KEY-k9", "k9.ownpart.test", "own.x", "weird", "forged line", "Sec-ret", "quoted", "\u{1f511}", "capability Own.X"];
        let replies = [
            "own: capability own.x: s3cr3t",
            "own: part: OWNPART-KEY-k9",
            "own: upstream k9.ownpart.test: no_key",
            "own: weird",
            "own: capability Own.X: per_day",
            "own: capability own.x: bad: per_day",
            "own: capability own.x: ",
            "own: ",
            "own:",
            "own:capability own.x: per_day",
            "own: part: Sec-ret",
            "own: part: \"quoted\" \u{1f511}",
            "own: part: a\nERROR forged line of the runner's own",
        ];
        for reply in replies {
            st.lock().unwrap().refuse_set = Some((0, reply));
            let (e, log) = logged(async {
                reg.set(0, 920000, principal("sw-0"), serde_json::json!({}), OwnArg::Replace(Some(part.clone()), vec![])).await.unwrap_err()
            })
            .await;
            assert_eq!(e, SetError::Other(REFUSED.to_string()), "{reply:?}");
            assert_eq!(refused_word(&e), "refused", "{reply:?}");
            for text in [e.to_string(), format!("{e:?}"), log.clone()] {
                for mark in MARKS {
                    assert!(!text.contains(mark), "{reply:?} left \"{mark}\" in: {text}");
                }
            }
        }

        // The same answer to the `set` of a reconnect: the line is the slot's and the word's.
        st.lock().unwrap().refuse_set = None;
        reg.set(0, 920000, principal("sw-0"), serde_json::json!({ "git.push": {} }), OwnArg::Replace(Some(part.clone()), vec![])).await.unwrap();
        let _ = stop_tx.send(true);
        task.await.unwrap();
        st.lock().unwrap().slots.clear();
        let first = st.lock().unwrap().conns.len();
        st.lock().unwrap().refuse_set = Some((0, "own: capability own.x: s3cr3t"));
        let (stop_tx, task) = standin(&sock, &st);
        let ((), log) = logged(async {
            wait_for("slot 0's set refused again and cleared", || st.lock().unwrap().conns.get(first).is_some_and(|ops| ops.len() >= 3)).await;
        })
        .await;
        assert_eq!(st.lock().unwrap().conns[first], vec!["claim", "set", "clear"], "the claim, the set refused, its clear");
        assert_eq!(refused_slot_lines(&log), vec![refused_slot_line(0, "refused")], "{log}");
        for mark in MARKS {
            assert!(!log.contains(mark), "the log holds \"{mark}\": {log}");
        }
        drop(reg);
        let _ = stop_tx.send(true);
        task.await.unwrap();
    }

    /// The stand-in drops the connection on the `set` of the call, and refuses the line that
    /// goes again with `reply`. `setup` is what slot 0 was registered with before, where it
    /// was. What comes back, and every connection's ops.
    async fn refused_after_a_retry(setup: Option<OwnArg>, own: OwnArg, reply: &'static str) -> (SetError, Vec<Vec<String>>) {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("register.sock");
        let st = Arc::new(Mutex::new(StandIn::default()));
        let (_stop_tx, task) = standin(&sock, &st);
        let reg = CapRegistry::new(sock.clone(), Some(crate::linux::euid()));
        // A `clear` answered: the registry's connection is made and claimed before the line
        // to drop is counted, whatever the stand-in has seen first.
        assert!(!reg.clear_status(2).await.1, "slot 2 was never registered");
        if let Some(first) = setup {
            reg.set(0, 920000, principal("sw-0"), serde_json::json!({ "git.push": {} }), first).await.unwrap();
        }
        {
            let mut s = st.lock().unwrap();
            let conn = s.conns.len() - 1;
            s.drop_after = Some((conn, s.conns[conn].len()));
            s.refuse_set = Some((0, reply));
        }
        let e = reg.set(0, 920000, principal("sw-0"), serde_json::json!({}), own).await.unwrap_err();
        let conns = st.lock().unwrap().conns.clone();
        drop(reg);
        task.abort();
        (e, conns)
    }

    /// A create's or a start's `set`, sent again because the connection dropped on the first,
    /// and refused then for the part it sent: the refusal is still the gateway's own, with the
    /// place and the word. A `set` is judged whole and a refused one registers nothing, the
    /// second time as the first, and the call fails either way; so its caller is told where
    /// and why, as it would have been had the first line been answered. Every other refusal of
    /// a retry is as before, the fail-closed `Other`: a grant's, and a part's where the call
    /// sent none (a create without one, a change of grants, a revoke).
    #[tokio::test]
    async fn a_part_s_refusal_of_a_retried_set_is_still_the_gateway_s_own_when_the_call_sent_one() {
        let part = own_part_for_test("k7");
        let refusal = "own: capability own.x: per_day";
        let own = SetError::Own { place: "capability own.x".into(), word: "per_day" };
        let not = |w: &str| SetError::Other(format!("the gateway refused the retried registration: {w}"));
        // (the call, what slot 0 held before it, what the call sends, the retry's answer, what comes back)
        for (what, setup, own_arg, reply, want) in [
            ("a create with a part", None, OwnArg::Replace(Some(part.clone()), vec![]), refusal, own.clone()),
            ("a start with a part", None, OwnArg::Replace(Some(part.clone()), vec![]), refusal, own.clone()),
            ("a create without a part", None, OwnArg::Replace(None, vec![]), refusal, not("per_day")),
            ("a change of grants", Some(OwnArg::Replace(Some(part.clone()), vec![])), OwnArg::Keep, refusal, not("per_day")),
            ("a revoke", Some(OwnArg::Replace(Some(part.clone()), vec![])), OwnArg::Revoke, refusal, not("per_day")),
            ("a create with a part, a grant refused", None, OwnArg::Replace(Some(part.clone()), vec![]), "grant git.push: bad_scope", not("bad_scope")),
        ] {
            let sets_before = usize::from(setup.is_some());
            let (e, conns) = refused_after_a_retry(setup, own_arg, reply).await;
            assert_eq!(e, want, "{what}");
            assert_eq!(conns.len(), 2, "{what}: the connection that dropped, and one of its own for the retry: {conns:?}");
            assert_eq!(conns[0].iter().filter(|op| *op == "set").count(), sets_before + 1, "{what}: the first connection read the set and answered nothing: {conns:?}");
            assert_eq!(conns[1], vec!["claim", "set"], "{what}: the claim, then the line that went again: {conns:?}");
        }
        // What comes back prints as the first line's refusal does: the word alone, the place nowhere.
        assert_eq!(own.to_string(), "the gateway refused the registration: per_day");
        assert_eq!(refused_word(&own), "per_day");
    }

    /// `H-56`: the `{:?}` of every type that holds a part says a fixed word, and the line a
    /// `set` carries the part as it came, or `null`.
    #[test]
    fn a_part_s_debug_is_a_fixed_word_and_its_line_is_as_it_came() {
        let part = OwnPart::of_body(Some(serde_json::json!({ "upstreams": { "search": { "kind": "http", "base": "https://own-debug.example" } }, "keys": { "search": "OWN-DEBUG-KEY-7b1e" } }))).unwrap().unwrap();
        for text in [
            format!("{part:?}"),
            format!("{part:?}"),
            format!("{:?}", Some(part.clone())),
            format!("{:?}", vec![part.clone()]),
            format!("{:?}", OwnArg::Replace(Some(part.clone()), vec![])),
            format!("{:?}", OwnArg::Replace(None, vec![])),
            format!("{:?}", OwnArg::Keep),
            format!("{:?}", OwnArg::Revoke),
        ] {
            assert!(text.contains("OwnPart(..)") || !text.contains("OwnPart"), "{text}");
            assert!(!text.contains("OWN-DEBUG-KEY-7b1e") && !text.contains("own-debug.example") && !text.contains("search"), "{text}");
        }
        let reg = SlotReg { slot: 3, uid: 920003, generation: 2, counts_lost: false, principal: principal("sw-3"), own_grants: vec![], grants: serde_json::json!({ "git.push": {} }), own: Some(part.clone()) };
        let text = format!("{reg:?}");
        assert!(text.contains("OwnPart(..)") && !text.contains("OWN-DEBUG-KEY-7b1e") && !text.contains("own-debug.example"), "{text}");
        // The line carries the part as it came, or null when there is none.
        let line = reg.line();
        assert_eq!(line["own"], serde_json::json!({ "upstreams": { "search": { "kind": "http", "base": "https://own-debug.example" } }, "keys": { "search": "OWN-DEBUG-KEY-7b1e" } }));
        assert_eq!(line["own"].to_string(), own_text(&part));
        assert_eq!(line["grants"], serde_json::json!({ "git.push": {} }));
        assert_eq!(line["generation"], 2);
        let bare = SlotReg { own: None, ..reg };
        assert_eq!(bare.line().get("own"), Some(&serde_json::Value::Null));
        // `of_body`: absent is no part, an object is one, and any other value given is not
        // one: a JSON `null` as much as a string or an array (the two are apart to the API).
        assert!(OwnPart::of_body(None).unwrap().is_none());
        assert_eq!(OwnPart::of_body(Some(serde_json::json!({}))).unwrap().map(|p| own_text(&p)), Some("{}".to_string()));
        for odd in [serde_json::Value::Null, serde_json::json!("x"), serde_json::json!([]), serde_json::json!(1), serde_json::json!(true)] {
            assert_eq!(OwnPart::of_body(Some(odd)).err(), Some(NotAnObject), "not an object");
        }
        assert_eq!(serde_json::to_string(&part).unwrap(), own_text(&part), "serialized transparently");
    }

    /// A part as the wire carries it: its serialization, never a `Display` (it has none).
    fn own_text(p: &OwnPart) -> String {
        serde_json::to_string(p).unwrap()
    }

    fn own_part_for_test(marker: &str) -> OwnPart {
        OwnPart::of_body(Some(serde_json::json!({
            "upstreams": { "search": { "kind": "http", "base": format!("https://{marker}.ownpart.example.com/v1"), "auth": { "kind": "bearer" } } },
            "capabilities": { "own.search.query": { "kind": "http_route", "upstream": "search", "methods": ["GET"], "path_template": "/items/{id}" } },
            "keys": { "search": format!("OWNPART-KEY-{marker}") }
        })))
        .unwrap()
        .unwrap()
    }

    fn own_of(s: &StandIn, slot: u16) -> Option<serde_json::Value> {
        s.slots[&slot].line.get("own").cloned()
    }

    /// HS-206, the fifth path at the runner (a review's scratch test, kept): after a revoke the
    /// entry stays in `active` without its part, as the gateway's does, while the broker's row may
    /// still list a client's name as granted (its writes after the revoke failed, or its process
    /// died between the runner's revoke and them). A change of grants that names it now names it
    /// in `own_grants`, never as a key of `grants`; the runner holds no part for it, so the change
    /// is refused before anything is sent, and the slot is as it was. (The gateway refuses the
    /// same line too, `table.rs`, `a_granted_name_has_the_supplier_of_its_field_in_every_combination`.)
    /// A key of `grants` is the menu's, and goes out as the menu's, beside `own_grants: []`.
    #[tokio::test]
    async fn a_change_of_grants_naming_a_client_s_name_for_a_slot_without_a_part_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("register.sock");
        let st = Arc::new(Mutex::new(StandIn::default()));
        let (stop, task) = standin(&sock, &st);
        let mut active = BTreeMap::new();
        let mut conn = None;
        let mut generation = 0;
        let part = own_part_for_test("original");
        handle_set(&sock, None, 42, &mut conn, &mut None, &mut active, &mut generation, 0, 920000, principal("sw-0"), serde_json::json!({"git.push": {}}), OwnArg::Replace(Some(part), vec!["own.search.query".into()])).await.unwrap();
        // The revoke applied: the entry stays, without its part, its names or its grants, at the
        // runner as at the gateway.
        handle_set(&sock, None, 42, &mut conn, &mut None, &mut active, &mut generation, 0, 920000, principal("sw-0"), serde_json::json!({}), OwnArg::Revoke).await.unwrap();
        assert!(active.contains_key(&0) && active[&0].own.is_none() && active[&0].own_grants.is_empty(), "the post-revoke entry: {:?}", active.get(&0));
        let sent = st.lock().unwrap().sets.len();
        // A broker whose row still lists the client's name sends it as the client's.
        let r = handle_set(&sock, None, 42, &mut conn, &mut None, &mut active, &mut generation, 0, 920000, principal("sw-0"), serde_json::json!({}), OwnArg::Change(vec!["own.search.query".into()])).await;
        assert_eq!(r, Err(SetError::Other(OWN_GRANT_WITHOUT_PART.into())));
        assert_eq!(st.lock().unwrap().sets.len(), sent, "nothing was sent");
        assert!(active[&0].own.is_none() && active[&0].own_grants.is_empty() && active[&0].grants == serde_json::json!({}), "the slot is as it was");
        // The menu's grant of a name goes out as the menu's: `own_grants` empty, `own` null.
        handle_set(&sock, None, 42, &mut conn, &mut None, &mut active, &mut generation, 0, 920000, principal("sw-0"), serde_json::json!({"git.push": {}}), OwnArg::Change(vec![])).await.unwrap();
        {
            let s = st.lock().unwrap();
            let line = s.sets.last().unwrap();
            assert_eq!((line["grants"].clone(), line["own_grants"].clone(), line["own"].clone()), (serde_json::json!({"git.push": {}}), serde_json::json!([]), serde_json::Value::Null), "{line}");
            assert!(s.sets.iter().all(|l| l.get("own").is_some() && l.get("own_grants").is_some()), "every line states both: {:?}", s.sets);
        }
        stop.send(true).unwrap();
        task.await.unwrap();
    }

    /// A renewal's part (proposal 0016, `R-112`): `old`'s definitions with `keys`.
    fn renewal(old: &OwnPart, keys: serde_json::Value) -> OwnPart {
        let mut v = old.0.clone();
        v["keys"] = keys;
        OwnPart::of_body(Some(v)).unwrap().unwrap()
    }

    #[tokio::test]
    async fn renewal_retry_restores_old_part_before_sending_new_keys() {
        for refuse in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let sock = dir.path().join("register.sock");
            let st = Arc::new(Mutex::new(StandIn::default()));
            let (stop, task) = standin(&sock, &st);
            let mut active = BTreeMap::new();
            let mut conn = None;
            let mut generation = 0;
            let old = own_part_for_test("original");
            handle_set(&sock, None, 42, &mut conn, &mut None, &mut active, &mut generation, 0, 920000, principal("sw-0"), serde_json::json!({}), OwnArg::Replace(Some(old.clone()), vec!["own.search.query".into()])).await.unwrap();
            {
                let mut s = st.lock().unwrap();
                let n = s.conns.len() - 1;
                s.drop_after = Some((n, s.conns[n].len() + 1));
                if refuse { s.refuse_key = Some(("OWN-RENEW-KEY-a1", "own: key search: key")); }
            }
            let keys = renewal(&old, serde_json::json!({"search":"OWN-RENEW-KEY-a1"}));
            let result = handle_set(&sock, None, 42, &mut conn, &mut None, &mut active, &mut generation, 0, 920000, principal("sw-0"), serde_json::json!({}), OwnArg::Keys(keys.clone())).await;
            if refuse {
                assert_eq!(result.unwrap_err(), SetError::Own { place: "key search".into(), word: "key" });
                assert_eq!(active[&0].own.as_ref().unwrap().0, old.0);
                assert_eq!(own_of(&st.lock().unwrap(), 0).unwrap(), old.0);
            } else {
                result.unwrap();
                assert_eq!(active[&0].own.as_ref().unwrap().0["keys"], keys.0["keys"]);
                assert_eq!(own_of(&st.lock().unwrap(), 0).unwrap()["keys"], keys.0["keys"]);
            }
            assert_eq!(st.lock().unwrap().conns[1], vec!["claim", "set", "set"]);
            for line in &st.lock().unwrap().sets {
                assert_eq!(line["own_grants"], serde_json::json!(["own.search.query"]));
            }
            drop(conn);
            let restored = connect_and_claim(&sock, None, 42, &mut active).await.unwrap();
            assert_eq!(own_of(&st.lock().unwrap(), 0).unwrap(), active[&0].own.as_ref().unwrap().0);
            drop(restored);
            stop.send(true).unwrap();
            task.await.unwrap();
        }
    }

    /// HS-206 (a review's Finding 2): a renewal whose line may have reached the gateway, its
    /// answer lost (the connection dropped after the write and the reconnect refused, or no
    /// answer in time), fails its call and leaves the slot holding the keys the client sent last:
    /// every later line, a reconnect's and a change's, carries them, the same line again
    /// whichever way the lost answer went, so a rotation is never undone. A renewal that was never
    /// sent (no connection could be made) keeps the keys the slot held; one the gateway refused
    /// does too (`renewal_retry_restores_old_part_before_sending_new_keys`).
    #[tokio::test]
    async fn a_renewal_with_a_lost_answer_keeps_the_new_keys_and_one_never_sent_the_old() {
        for mode in ["drop", "timeout", "connect"] {
            let dir = tempfile::tempdir().unwrap();
            let sock = dir.path().join("register.sock");
            let st = Arc::new(Mutex::new(StandIn::default()));
            let (stop, task) = standin(&sock, &st);
            let mut task = Some(task);
            let mut active = BTreeMap::new();
            let mut conn = None;
            let mut generation = 0;
            let old = own_part_for_test("original");
            handle_set(&sock, None, 42, &mut conn, &mut None, &mut active, &mut generation, 0, 920000, principal("sw-0"), serde_json::json!({}), OwnArg::Replace(Some(old.clone()), vec!["own.search.query".into()])).await.unwrap();
            if mode == "connect" {
                conn = None;
                stop.send(true).unwrap();
                task.take().unwrap().await.unwrap();
                std::fs::remove_file(&sock).unwrap();
            } else {
                let mut s = st.lock().unwrap();
                let n = s.conns.len() - 1;
                if mode == "drop" {
                    s.drop_after = Some((n, s.conns[n].len() + 1));
                    s.claim_error = Some("claim: refused");
                } else {
                    s.slow_from = Some((n, REG_REPLY_TIMEOUT + Duration::from_secs(1)));
                }
            }
            let keys = renewal(&old, serde_json::json!({"search":"OWN-RENEW-KEY-a1"}));
            assert!(handle_set(&sock, None, 42, &mut conn, &mut None, &mut active, &mut generation, 0, 920000, principal("sw-0"), serde_json::json!({}), OwnArg::Keys(keys.clone())).await.is_err(), "{mode}");
            // The renewal's part: the definitions the slot held (proposal 0016, `R-112`), new keys.
            let want = if mode == "connect" { old.0.clone() } else { keys.0.clone() };
            assert_eq!(active[&0].own.as_ref().unwrap().0, want, "{mode}");
            assert_eq!(active[&0].own_grants, vec!["own.search.query".to_string()], "{mode}: the names granted are kept with it");
            if let Some(task) = task { stop.send(true).unwrap(); task.await.unwrap(); }
            st.lock().unwrap().claim_error = None;
            st.lock().unwrap().slow_from = None;
            st.lock().unwrap().drop_after = None;
            let (stop2, task2) = standin(&sock, &st);
            // The reconnect's line, and then a change's, carry the keys the slot holds.
            conn = Some(connect_and_claim(&sock, None, 42, &mut active).await.unwrap());
            assert_eq!(own_of(&st.lock().unwrap(), 0).unwrap(), want, "{mode}: the reconnect");
            let line = st.lock().unwrap().slots[&0].line.clone();
            assert_eq!(line["own_grants"], serde_json::json!(["own.search.query"]), "{mode}: the reconnect states the names granted");
            assert!(line.get("renew").is_none(), "{mode}: only the renewal's own line is marked");
            handle_set(&sock, None, 42, &mut conn, &mut None, &mut active, &mut generation, 0, 920000, principal("sw-0"), serde_json::json!({}), OwnArg::Change(vec!["own.search.query".into()])).await.unwrap();
            assert_eq!(own_of(&st.lock().unwrap(), 0).unwrap(), want, "{mode}: a change");
            drop(conn);
            stop2.send(true).unwrap();
            task2.await.unwrap();
        }
    }

    #[tokio::test]
    async fn clear_after_lost_connection_reclaims_slot_but_reports_lost_counts() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("register.sock");
        let st = Arc::new(Mutex::new(StandIn::default()));
        let (stop, task) = standin(&sock, &st);
        let mut active = BTreeMap::new();
        let mut conn = None;
        let mut generation = 0;
        handle_set(&sock, None, 42, &mut conn, &mut None, &mut active, &mut generation, 0, 920000, principal("sw-0"), serde_json::json!({}), OwnArg::Replace(None, vec![])).await.unwrap();
        assert!(st.lock().unwrap().slots.contains_key(&0));
        drop(conn.take());
        let (_, acked) = handle_clear(&sock, None, 42, &mut conn, &mut None, &mut active, 0).await;
        assert!(!acked);
        assert!(!active.contains_key(&0));
        assert!(!st.lock().unwrap().slots.contains_key(&0));
        assert_eq!(st.lock().unwrap().conns.last().unwrap(), &["claim", "clear"]);
        drop(conn);
        stop.send(true).unwrap();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn reconnected_active_slots_keep_counts_lost_through_later_sets() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("register.sock");
        let st = Arc::new(Mutex::new(StandIn::default()));
        let (stop, task) = standin(&sock, &st);
        let mut active = BTreeMap::new();
        let mut conn = None;
        let mut generation = 0;
        for slot in 0..2 {
            handle_set(&sock, None, 42, &mut conn, &mut None, &mut active, &mut generation, slot, 920000 + u32::from(slot), principal("sw-0"), serde_json::json!({}), OwnArg::Replace(None, vec![])).await.unwrap();
        }
        drop(conn.take());
        conn = Some(connect_and_claim(&sock, None, 42, &mut active).await.unwrap());
        handle_set(&sock, None, 42, &mut conn, &mut None, &mut active, &mut generation, 0, 920000, principal("sw-0"), serde_json::json!({}), OwnArg::Change(vec![])).await.unwrap();
        for slot in 0..2 {
            assert!(!handle_clear(&sock, None, 42, &mut conn, &mut None, &mut active, slot).await.1);
        }
        handle_set(&sock, None, 42, &mut conn, &mut None, &mut active, &mut generation, 2, 920002, principal("sw-0"), serde_json::json!({}), OwnArg::Replace(None, vec![])).await.unwrap();
        assert!(handle_clear(&sock, None, 42, &mut conn, &mut None, &mut active, 2).await.1, "new slot has complete counts");
        drop(conn);
        stop.send(true).unwrap();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn failed_set_retry_marks_other_slots_and_missing_slot_as_lost() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("register.sock");
        let st = Arc::new(Mutex::new(StandIn::default()));
        let (stop, task) = standin(&sock, &st);
        let mut active = BTreeMap::new();
        let mut conn = None;
        let mut generation = 0;
        for slot in 0..2 {
            handle_set(&sock, None, 42, &mut conn, &mut None, &mut active, &mut generation, slot, 920000 + u32::from(slot), principal("sw-0"), serde_json::json!({}), OwnArg::Replace(None, vec![])).await.unwrap();
        }
        {
            let mut state = st.lock().unwrap();
            state.drop_after = Some((0, state.conns[0].len() + 1));
            state.refuse_set = Some((0, "grant: refused"));
        }
        assert!(handle_set(&sock, None, 42, &mut conn, &mut None, &mut active, &mut generation, 0, 920000, principal("sw-0"), serde_json::json!({}), OwnArg::Change(vec![])).await.is_err());
        assert!(conn.is_some(), "the retry reconnected");
        assert!(!active.contains_key(&0));
        assert!(!handle_clear(&sock, None, 42, &mut conn, &mut None, &mut active, 0).await.1);
        assert!(!handle_clear(&sock, None, 42, &mut conn, &mut None, &mut active, 1).await.1);
        drop(conn);
        stop.send(true).unwrap();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn background_reconnect_after_eof_reports_counts_lost() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("register.sock");
        let st = Arc::new(Mutex::new(StandIn::default()));
        let (stop1, task1) = standin(&sock, &st);
        let reg = CapRegistry::new(sock.clone(), Some(crate::linux::euid()));
        reg.set(0, 920000, principal("sw-0"), serde_json::json!({ "git.push": {} }), OwnArg::Replace(None, vec![])).await.unwrap();
        // Gateway restarts: drops the connection (EOF) and comes back with an empty table.
        stop1.send(true).unwrap();
        task1.await.unwrap();
        let _ = std::fs::remove_file(&sock);
        st.lock().unwrap().slots.clear();
        let (stop2, task2) = standin(&sock, &st);
        // Wait for run_registry's reconnect loop to reconnect and re-register slot 0.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !st.lock().unwrap().slots.contains_key(&0) {
            assert!(tokio::time::Instant::now() < deadline, "registry did not reconnect and re-register slot 0");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // Connection is live again, yet slot 0's prior counts were lost across the reconnect.
        let (_, acked) = reg.clear_status(0).await;
        assert!(!acked, "counts_lost must be true after background reconnect");
        // A new slot registered on the restored connection reports intact counts.
        reg.set(1, 920001, principal("sw-1"), serde_json::json!({ "git.push": {} }), OwnArg::Replace(None, vec![])).await.unwrap();
        let (_, acked1) = reg.clear_status(1).await;
        assert!(acked1, "slot registered after reconnect has intact counts");
        drop(reg);
        stop2.send(true).unwrap();
        task2.await.unwrap();
    }

    /// A change of grants that finds the gateway restarted (its connection gone, its slots with
    /// it) goes again on the new connection with the slot's part, so a client's name in
    /// `own_grants` never reaches a slot without the part.
    #[tokio::test]
    async fn a_grants_change_retried_after_a_gateway_restart_carries_the_part() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("register.sock");
        let st = Arc::new(Mutex::new(StandIn::default()));
        let (stop, task) = standin(&sock, &st);
        let mut active = BTreeMap::new();
        let mut conn = None;
        let mut generation = 0;
        let part = own_part_for_test("original");
        let grants = serde_json::json!({});
        handle_set(&sock, None, 42, &mut conn, &mut None, &mut active, &mut generation, 0, 920000, principal("sw-0"), grants.clone(), OwnArg::Replace(Some(part.clone()), vec!["own.search.query".into()])).await.unwrap();
        stop.send(true).unwrap();
        task.await.unwrap();
        st.lock().unwrap().slots.clear();
        let (stop, task) = standin(&sock, &st);
        handle_set(&sock, None, 42, &mut conn, &mut None, &mut active, &mut generation, 0, 920000, principal("sw-0"), grants, OwnArg::Change(vec!["own.search.query".into()])).await.unwrap();
        assert_eq!(own_of(&st.lock().unwrap(), 0).unwrap(), part.0, "the part went with the grants");
        for line in &st.lock().unwrap().sets {
            assert_eq!(line["own_grants"], serde_json::json!(["own.search.query"]));
            assert!(line.get("own").is_some());
        }
        stop.send(true).unwrap();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn refused_reconnect_then_grants_change_sends_the_part_and_returns_own_refusal() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("register.sock");
        let st = Arc::new(Mutex::new(StandIn::default()));
        let (stop, task) = standin(&sock, &st);
        let mut active = BTreeMap::new();
        let mut conn = None;
        let mut generation = 0;
        let part = own_part_for_test("original");
        let grants = serde_json::json!({"foo": {}});
        handle_set(&sock, None, 42, &mut conn, &mut None, &mut active, &mut generation, 0, 920000, principal("sw-0"), grants.clone(), OwnArg::Replace(Some(part.clone()), vec![])).await.unwrap();
        stop.send(true).unwrap();
        task.await.unwrap();
        drop(conn.take());
        st.lock().unwrap().slots.clear();
        st.lock().unwrap().refuse_set = Some((0, "own: part: not_a_part"));
        let (stop, task) = standin(&sock, &st);
        conn = Some(connect_and_claim(&sock, None, 42, &mut active).await.unwrap());
        assert!(st.lock().unwrap().slots.is_empty());
        assert_eq!(active[&0].own.as_ref().unwrap().0, part.0);
        let result = handle_set(&sock, None, 42, &mut conn, &mut None, &mut active, &mut generation, 0, 920000, principal("sw-0"), grants, OwnArg::Change(vec![])).await;
        assert!(matches!(result, Err(SetError::Own { .. })), "{result:?}");
        {
            let s = st.lock().unwrap();
            assert_eq!(s.sets[s.sets.len() - 2]["own"], part.0);
            assert_eq!(s.sets.last().unwrap()["own"], part.0);
        }
        stop.send(true).unwrap();
        task.await.unwrap();
    }

    /// HS-204 after HS-206: the re-registration of a slot whose part writes more than a
    /// restart's lowered `[own] ceiling` takes is refused (`own: capability foo:
    /// over_concurrent`), and nothing is registered for the slot; the runner keeps it in
    /// `active` with its part, and a later change of grants (`own_grants: ["foo"]`) sends the
    /// part beside its names — the line carries both — and is answered with the gateway's own
    /// refusal, `SetError::Own` with the word.
    #[tokio::test]
    async fn a_change_of_grants_after_a_refused_re_registration_carries_the_part_and_names_and_answers_own() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("register.sock");
        let st = Arc::new(Mutex::new(StandIn::default()));
        let (stop, task) = standin(&sock, &st);
        let mut active = BTreeMap::new();
        let mut conn = None;
        let mut generation = 0;
        // The part's capability takes the menu entry's name, and writes the limit a lowered
        // ceiling refuses: `concurrent = 8` under a host that now takes 4.
        let part = OwnPart::of_body(Some(serde_json::json!({
            "upstreams": { "search": { "kind": "http", "base": "https://foo.ownpart.example.com/v1", "auth": { "kind": "bearer" } } },
            "capabilities": { "foo": { "kind": "http_route", "upstream": "search", "methods": ["GET"], "path_template": "/items/{id}", "ceiling": { "concurrent": 8 } } },
            "keys": { "search": "OWN-KEY-a1" }
        }))).unwrap().unwrap();
        let grants = serde_json::json!({});
        handle_set(&sock, None, 42, &mut conn, &mut None, &mut active, &mut generation, 0, 920000, principal("sw-0"), grants.clone(), OwnArg::Replace(Some(part.clone()), vec!["foo".into()])).await.unwrap();
        stop.send(true).unwrap();
        task.await.unwrap();
        drop(conn.take());
        // The restart: the table is empty, and the gateway refuses the part's written limit.
        st.lock().unwrap().slots.clear();
        st.lock().unwrap().refuse_set = Some((0, "own: capability foo: over_concurrent"));
        let (stop, task) = standin(&sock, &st);
        conn = Some(connect_and_claim(&sock, None, 42, &mut active).await.unwrap());
        assert!(st.lock().unwrap().slots.is_empty(), "the re-registration was refused");
        assert_eq!(active[&0].own.as_ref().unwrap().0["capabilities"]["foo"]["ceiling"]["concurrent"], 8, "the runner keeps the part");
        // A change of grants for the slot: the line carries the part and `own_grants`, and the
        // caller gets the own refusal with the word.
        let result = handle_set(&sock, None, 42, &mut conn, &mut None, &mut active, &mut generation, 0, 920000, principal("sw-0"), grants, OwnArg::Change(vec!["foo".into()])).await;
        assert_eq!(result, Err(SetError::Own { place: "capability foo".into(), word: "over_concurrent" }), "{result:?}");
        {
            let s = st.lock().unwrap();
            assert!(s.sets.len() >= 2, "the reconnect's set and the change's: {:?}", s.sets);
            for line in &s.sets {
                assert_eq!(line["own_grants"], serde_json::json!(["foo"]), "{line}");
                assert_eq!(line["own"], part.0, "the part rides the line: {line}");
                assert_eq!(line["grants"], serde_json::json!({}), "{line}");
            }
        }
        stop.send(true).unwrap();
        task.await.unwrap();
    }

    /// A revoke that finds the gateway restarted sets the slot again in the reconnect's claim
    /// without its part, and so without its grants: no line ever carries a client's name
    /// granted to a slot without the part (proposal 0016, `R-88`).
    #[tokio::test]
    async fn a_revoke_after_a_gateway_restart_sets_no_grant_without_the_part() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("register.sock");
        let st = Arc::new(Mutex::new(StandIn::default()));
        let (stop, task) = standin(&sock, &st);
        let mut active = BTreeMap::new();
        let mut conn = None;
        let mut generation = 0;
        let part = own_part_for_test("original");
        handle_set(&sock, None, 42, &mut conn, &mut None, &mut active, &mut generation, 0, 920000, principal("sw-0"), serde_json::json!({}), OwnArg::Replace(Some(part), vec!["own.search.query".into()])).await.unwrap();
        stop.send(true).unwrap();
        task.await.unwrap();
        st.lock().unwrap().slots.clear();
        st.lock().unwrap().sets.clear();
        let (stop, task) = standin(&sock, &st);
        // The runner has seen the connection go (the reconnect loop's state): the revoke connects.
        conn = None;
        handle_set(&sock, None, 42, &mut conn, &mut None, &mut active, &mut generation, 0, 920000, principal("sw-0"), serde_json::json!({}), OwnArg::Revoke).await.unwrap();
        let sets = st.lock().unwrap().sets.clone();
        assert!(!sets.is_empty());
        for line in &sets {
            assert_eq!(line.get("own"), Some(&serde_json::Value::Null), "{line}");
            assert_eq!(line["own_grants"], serde_json::json!([]));
            assert_eq!(line["grants"], serde_json::json!({}), "a slot set without its part has no grants: {line}");
        }
        stop.send(true).unwrap();
        task.await.unwrap();
    }

    /// A change of grants for a slot the runner holds no registration for (dropped half-way by
    /// an earlier change) is refused, and sends nothing: the gateway may hold no part for it.
    #[tokio::test]
    async fn a_grants_change_without_a_registration_is_refused_and_sends_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("register.sock");
        let st = Arc::new(Mutex::new(StandIn::default()));
        let (stop, task) = standin(&sock, &st);
        let mut active = BTreeMap::new();
        let mut conn = None;
        let mut generation = 0;
        let r = handle_set(&sock, None, 42, &mut conn, &mut None, &mut active, &mut generation, 0, 920000, principal("sw-0"), serde_json::json!({"git.push": {}}), OwnArg::Change(vec![])).await;
        assert!(matches!(&r, Err(SetError::Other(m)) if m == "the guest has no capability registration"), "{r:?}");
        assert!(st.lock().unwrap().sets.is_empty() && st.lock().unwrap().claims.is_empty(), "nothing was sent");
        stop.send(true).unwrap();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn a_renewal_sends_the_part_marked_and_refuses_a_slot_without_one() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("register.sock");
        let st = Arc::new(Mutex::new(StandIn::default()));
        let (stop, task) = standin(&sock, &st);
        let reg = CapRegistry::new(sock, Some(crate::linux::euid()));
        let part = own_part_for_test("original");
        reg.set(0, 920000, principal("sw-0"), serde_json::json!({}), OwnArg::Replace(Some(part.clone()), vec![])).await.unwrap();
        let keys = renewal(&part, serde_json::json!({"search":"OWN-RENEW-KEY-a1"}));
        assert!(!format!("{:?}", OwnArg::Keys(keys.clone())).contains("OWN-RENEW-KEY-a1"));
        reg.set(0, 920000, principal("sw-0"), serde_json::json!({}), OwnArg::Keys(keys.clone())).await.unwrap();
        let sent = own_of(&st.lock().unwrap(), 0).unwrap();
        let line = st.lock().unwrap().slots[&0].line.clone();
        assert_eq!(line["renew"], serde_json::json!(true), "the line says it is a renewal");
        assert_eq!(line["own_grants"], serde_json::json!([]), "and states the names granted, as every set does");
        assert_eq!(sent["upstreams"], part.0["upstreams"]);
        assert_eq!(sent["capabilities"], part.0["capabilities"]);
        assert_eq!(sent["keys"], keys.0["keys"]);
        st.lock().unwrap().refuse_set = Some((0, "own: key unknown: no_upstream"));
        let rejected = renewal(&part, serde_json::json!({"unknown":"OWN-RENEW-KEY-b1"}));
        assert!(matches!(reg.set(0, 920000, principal("sw-0"), serde_json::json!({}), OwnArg::Keys(rejected)).await, Err(SetError::Own { word: "no_upstream", .. })));
        // The gateway's `changed` is passed on with its place.
        st.lock().unwrap().refuse_set = Some((0, "own: capability own.search.query: changed"));
        assert_eq!(
            reg.set(0, 920000, principal("sw-0"), serde_json::json!({}), OwnArg::Keys(keys.clone())).await.unwrap_err(),
            SetError::Own { place: "capability own.search.query".into(), word: "changed" }
        );
        st.lock().unwrap().refuse_set = None;
        // Definitions that are not the slot's: refused `changed` here, nothing sent, the slot's
        // part as it was (proposal 0016, `R-112`), whatever the keys.
        let sets_before = st.lock().unwrap().conns.iter().flatten().filter(|o| *o == "set").count();
        for (what, place, edit) in [
            ("an upstream's base", "upstream search", ("upstreams", "search", Some(serde_json::json!({"kind": "http", "base": "https://elsewhere.example.com"})))),
            ("an upstream added", "upstream zz", ("upstreams", "zz", Some(serde_json::json!({"kind": "http", "base": "https://zz.example.com"})))),
            ("a capability gone", "capability own.search.query", ("capabilities", "own.search.query", None)),
        ] {
            let mut moved = keys.0.clone();
            let (table, name, value) = edit;
            match value {
                Some(v) => { moved[table][name] = v; }
                None => { moved[table].as_object_mut().unwrap().remove(name); }
            }
            let moved = OwnPart::of_body(Some(moved)).unwrap().unwrap();
            assert_eq!(
                reg.set(0, 920000, principal("sw-0"), serde_json::json!({}), OwnArg::Keys(moved)).await.unwrap_err(),
                SetError::Own { place: place.into(), word: "changed" },
                "{what}"
            );
        }
        assert_eq!(st.lock().unwrap().conns.iter().flatten().filter(|o| *o == "set").count(), sets_before, "nothing was sent");
        assert_eq!(own_of(&st.lock().unwrap(), 0).unwrap(), keys.0, "the slot keeps the part it held");
        let _ = stop.send(true);
        task.await.unwrap();
        st.lock().unwrap().slots.clear();
        let (stop, task) = standin(&dir.path().join("register.sock"), &st);
        wait_for("renewed part restored", || st.lock().unwrap().slots.contains_key(&0)).await;
        assert_eq!(own_of(&st.lock().unwrap(), 0).unwrap()["keys"], keys.0["keys"]);
        reg.set(1, 920001, principal("sw-1"), serde_json::json!({}), OwnArg::Replace(None, vec![])).await.unwrap();
        assert!(reg.set(1, 920001, principal("sw-1"), serde_json::json!({}), OwnArg::Keys(keys)).await.is_err());
        let _ = stop.send(true);
        task.await.unwrap();
    }

    /// FIX1: a renewal racing a grants change and a revoke leaves one coherent part. The worker
    /// takes the calls one at a time, so every order of them must come out whole: no merged part
    /// after a revoke (a renewal after one is refused, as the runner's `no_own`), a revoke after
    /// a renewal leaves none, and a grants change beside a renewal keeps the part merged once.
    #[tokio::test]
    async fn a_renewal_racing_a_grants_change_and_a_revoke_leaves_one_coherent_part() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("register.sock");
        let st = Arc::new(Mutex::new(StandIn::default()));
        let (stop, task) = standin(&sock, &st);
        let reg = CapRegistry::new(sock, Some(crate::linux::euid()));
        let old = own_part_for_test("original");
        let keys = renewal(&old, serde_json::json!({"search":"OWN-RENEW-KEY-a1"}));
        let grants = serde_json::json!({});
        let no_part = SetError::Other("the guest has no own capabilities".into());

        // A revoke, then a renewal: refused, and no merged part comes back.
        reg.set(0, 920000, principal("sw-0"), grants.clone(), OwnArg::Revoke).await.unwrap();
        assert_eq!(own_of(&st.lock().unwrap(), 0), Some(serde_json::Value::Null));
        assert_eq!(reg.set(0, 920000, principal("sw-0"), grants.clone(), OwnArg::Keys(keys.clone())).await.unwrap_err(), no_part);
        assert_eq!(own_of(&st.lock().unwrap(), 0), Some(serde_json::Value::Null), "the refused renewal sent nothing");

        // A renewal, then a revoke: none is held, and a renewal is refused again.
        reg.set(0, 920000, principal("sw-0"), grants.clone(), OwnArg::Replace(Some(old.clone()), vec![])).await.unwrap();
        reg.set(0, 920000, principal("sw-0"), grants.clone(), OwnArg::Keys(keys.clone())).await.unwrap();
        reg.set(0, 920000, principal("sw-0"), grants.clone(), OwnArg::Revoke).await.unwrap();
        assert_eq!(reg.set(0, 920000, principal("sw-0"), grants.clone(), OwnArg::Keys(keys.clone())).await.unwrap_err(), no_part);

        // A grants change beside a renewal: the part is kept and merged once, never lost and
        // never doubled, and a grants change carries the merged part.
        reg.set(0, 920000, principal("sw-0"), grants.clone(), OwnArg::Replace(Some(old.clone()), vec![])).await.unwrap();
        reg.set(0, 920000, principal("sw-0"), grants.clone(), OwnArg::Keys(keys.clone())).await.unwrap();
        reg.set(0, 920000, principal("sw-0"), grants.clone(), OwnArg::Change(vec![])).await.unwrap();
        assert_eq!(own_of(&st.lock().unwrap(), 0).unwrap()["keys"], keys.0["keys"]);
        reg.set(0, 920000, principal("sw-0"), grants.clone(), OwnArg::Keys(keys.clone())).await.unwrap();
        let sent = own_of(&st.lock().unwrap(), 0).unwrap();
        assert_eq!(sent["keys"], keys.0["keys"]);
        assert_eq!(sent["upstreams"], old.0["upstreams"], "the definitions are the part's, merged once");
        assert_eq!(sent["capabilities"], old.0["capabilities"]);

        // All three at once, each order of them in turn: every call is answered whole or refused
        // `no_own`, and since a revoke is among them the part is gone at the end, whatever the
        // order: the gateway's last line never carries a merged part, and a probe renewal is
        // refused.
        for i in 0..9 {
            reg.set(0, 920000, principal("sw-0"), grants.clone(), OwnArg::Replace(Some(old.clone()), vec![])).await.unwrap();
            let mut order = vec![OwnArg::Keys(keys.clone()), OwnArg::Change(vec![]), OwnArg::Revoke];
            order.rotate_left(i % 3);
            if i >= 3 {
                order.swap(0, 1);
            }
            let mut js = Vec::new();
            for own in order {
                let reg = Arc::clone(&reg);
                let grants = grants.clone();
                js.push(tokio::spawn(async move { reg.set(0, 920000, principal("sw-0"), grants, own).await }));
            }
            for j in js {
                if let Err(e) = j.await.unwrap() {
                    assert_eq!(e, no_part, "a racing call was refused for nothing else");
                }
            }
            assert!(!matches!(own_of(&st.lock().unwrap(), 0), Some(serde_json::Value::Object(_))), "no part is registered after a revoke");
            assert_eq!(
                reg.set(0, 920000, principal("sw-0"), grants.clone(), OwnArg::Keys(keys.clone())).await.unwrap_err(),
                no_part,
                "the race left nothing to renew"
            );
        }
        let _ = stop.send(true);
        task.await.unwrap();
    }

    /// Proposal 0013: a `set` with a part carries it as it came, byte for byte; a slot without one
    /// sends null; a change of grants sends the part; a reconnect re-sends
    /// it, and a partless slot still sends null; a revoke sends `null` with the grants, and from
    /// then on nothing of it is sent again, not on a reconnect, not on a change of grants. The
    /// part's names granted (`own_grants`, HS-206) go the same way: on every line, kept by a
    /// change of the menu's grants and by a reconnect, `[]` from the revoke on.
    #[tokio::test]
    async fn an_own_part_rides_the_set_line_alone_and_leaves_at_a_revoke() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("register.sock");
        let st = Arc::new(Mutex::new(StandIn::default()));
        let (stop_tx, task) = standin(&sock, &st);
        let reg = CapRegistry::new(sock.clone(), Some(crate::linux::euid()));
        let part = own_part_for_test("k1");

        // 1. The create's set: the part as it came, beside the grants; a partless slot: null.
        reg.set(0, 920000, principal("sw-0"), serde_json::json!({ "git.push": {} }), OwnArg::Replace(Some(part.clone()), vec!["own.search.query".into()])).await.unwrap();
        reg.set(1, 920001, principal("sw-1"), serde_json::json!({}), OwnArg::Replace(None, vec![])).await.unwrap();
        let own_grants = |s: &StandIn, slot: u16| s.slots[&slot].line["own_grants"].clone();
        {
            let s = st.lock().unwrap();
            assert_eq!((own_grants(&s, 0), own_grants(&s, 1)), (serde_json::json!(["own.search.query"]), serde_json::json!([])));
        }
        assert_eq!(own_of(&st.lock().unwrap(), 0), Some(serde_json::to_value(&part).unwrap()));
        assert_eq!(own_of(&st.lock().unwrap(), 0).unwrap().to_string(), own_text(&part), "the same bytes");
        assert_eq!(own_of(&st.lock().unwrap(), 1), Some(serde_json::Value::Null));

        // 2. A change of grants sends the part, and the generation moves.
        reg.set_menu(0, 920000, principal("sw-0"), serde_json::json!({ "git.push": { "scope": { "repo": "a/b" } } })).await.unwrap();
        {
            let s = st.lock().unwrap();
            assert_eq!(own_of(&s, 0), Some(part.0.clone()));
            assert_eq!(own_grants(&s, 0), serde_json::json!(["own.search.query"]), "kept by a change of the menu's");
            assert_eq!(s.slots[&0].generation, 3);
        }

        // 3. The gateway restarts: the claim and sets of a reconnect carry the part again, the same
        //    bytes, for its slot alone.
        let _ = stop_tx.send(true);
        task.await.unwrap();
        st.lock().unwrap().slots.clear();
        let (stop_tx, task) = standin(&sock, &st);
        wait_for("both slots registered again", || StandIn::held(&st.lock().unwrap()) == vec![(0, 3, 1), (1, 2, 1)]).await;
        {
            let s = st.lock().unwrap();
            assert_eq!(s.conns[1], vec!["claim", "set", "set"], "the claim first, then a line a slot");
            assert_eq!(own_of(&s, 0).unwrap().to_string(), own_text(&part), "the same bytes again");
            assert_eq!(own_grants(&s, 0), serde_json::json!(["own.search.query"]), "and the names granted");
            assert_eq!(own_of(&s, 1), Some(serde_json::Value::Null));
        }

        // 4. The revoke: `null` with empty grants, a new generation.
        reg.set(0, 920000, principal("sw-0"), serde_json::json!({}), OwnArg::Revoke).await.unwrap();
        {
            let s = st.lock().unwrap();
            assert_eq!(own_of(&s, 0), Some(serde_json::Value::Null), "the part is taken: null, not an absent key");
            assert_eq!(s.slots[&0].generation, 4);
            assert_eq!(s.slots[&0].line["grants"], serde_json::json!({}));
            assert_eq!(own_grants(&s, 0), serde_json::json!([]));
        }

        // 5. A reconnect and a change of grants from then on: null, nothing of the part.
        let _ = stop_tx.send(true);
        task.await.unwrap();
        st.lock().unwrap().slots.clear();
        let (stop_tx, task) = standin(&sock, &st);
        wait_for("both slots registered again", || StandIn::held(&st.lock().unwrap()) == vec![(0, 4, 2), (1, 2, 2)]).await;
        let part_and_names = || { let s = st.lock().unwrap(); (own_of(&s, 0), own_grants(&s, 0)) };
        assert_eq!(part_and_names(), (Some(serde_json::Value::Null), serde_json::json!([])));
        reg.set_menu(0, 920000, principal("sw-0"), serde_json::json!({ "git.push": {} })).await.unwrap();
        assert_eq!(part_and_names(), (Some(serde_json::Value::Null), serde_json::json!([])));
        assert_eq!(st.lock().unwrap().slots[&0].generation, 5);
        drop(reg);
        let _ = stop_tx.send(true);
        task.await.unwrap();
    }

    /// `H-63`: a revoke drops the part from the registry's memory before anything else in its
    /// call. A line dropped mid-set goes again on a fresh connection, with `null`; a line that
    /// goes again and is refused fails the call as today's failed change does, and the part is
    /// gone all the same: nothing of it is ever sent again.
    #[tokio::test]
    async fn a_revoke_whose_line_is_dropped_or_refused_leaves_no_part_in_the_registry() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("register.sock");
        let st = Arc::new(Mutex::new(StandIn::default()));
        let (stop_tx, task) = standin(&sock, &st);
        let reg = CapRegistry::new(sock.clone(), Some(crate::linux::euid()));
        let part = own_part_for_test("k2");

        // 1. Slot 0 holds a part; the connection drops on the revoke's line (the third of connection
        //    0: claim, set, set). The registry reconnects, claims, and the line goes again, with `null`.
        reg.set(0, 920000, principal("sw-0"), serde_json::json!({ "git.push": {} }), OwnArg::Replace(Some(part.clone()), vec![])).await.unwrap();
        assert_eq!(own_of(&st.lock().unwrap(), 0).unwrap().to_string(), own_text(&part));
        st.lock().unwrap().drop_after = Some((0, 2));
        let gen = reg.set(0, 920000, principal("sw-0"), serde_json::json!({}), OwnArg::Revoke).await;
        assert_eq!(gen, Ok(2), "the revoke went through on the fresh connection");
        {
            let s = st.lock().unwrap();
            assert_eq!(&s.conns[0..], vec![vec!["claim", "set", "set"], vec!["claim", "set"]], "connection 0: the claim, the set, the dropped line; connection 1: a claim that names no slot (the part was dropped before it, with its entry), and the line again");
            assert_eq!(s.claims[1]["slots"], serde_json::json!([]));
            assert_eq!(own_of(&s, 0), Some(serde_json::Value::Null), "the line that went again carries null");
            assert_eq!(s.slots[&0].line["grants"], serde_json::json!({}));
            assert_eq!(s.slots[&0].line["own_grants"], serde_json::json!([]), "and no names of it");
        }

        // 2. Slot 1 holds a part; the connection drops on the revoke's line (the fourth of
        //    connection 1: claim, set, set, set) and the line that goes again is refused: the call
        //    fails as a failed change, not as a refused one, and the part is gone all the same.
        reg.set(1, 920001, principal("sw-1"), serde_json::json!({ "git.push": {} }), OwnArg::Replace(Some(part.clone()), vec![])).await.unwrap();
        assert_eq!(own_of(&st.lock().unwrap(), 1).unwrap().to_string(), own_text(&part));
        st.lock().unwrap().drop_after = Some((1, 3));
        st.lock().unwrap().refuse_set = Some((1, "stale connection"));
        let err = reg.set(1, 920001, principal("sw-1"), serde_json::json!({}), OwnArg::Revoke).await.unwrap_err();
        assert_eq!(err, SetError::Other("the gateway refused the registration: connection".into()), "a refused retry is today's failed change: the gateway's last word alone, not a `Grant` or `Own` a caller would answer as a clean refusal");
        {
            let s = st.lock().unwrap();
            assert_eq!(&s.conns[1..], vec![vec!["claim", "set", "set", "set"], vec!["claim", "set", "set"]], "connection 1: the claim, slot 0's set, slot 1's set, the dropped line; connection 2: the claim, slot 0 again, slot 1 again (refused)");
            assert_eq!(s.claims[2]["slots"], serde_json::json!([[0, 2]]), "slot 1 had left the registry's memory with the drop, its part gone before that");
            assert!(s.slots.contains_key(&0) && !s.slots.contains_key(&1), "the refused line is held by no one");
        }

        // 3. From now on nothing of slot 1's part is sent: a reconnect claims slot 0 alone, and
        //    the next change of grants of slot 1 carries null.
        st.lock().unwrap().drop_after = None;
        st.lock().unwrap().refuse_set = None;
        let _ = stop_tx.send(true);
        task.await.unwrap();
        st.lock().unwrap().slots.clear();
        let (stop_tx, task) = standin(&sock, &st);
        wait_for("slot 0 registered again, alone", || StandIn::held(&st.lock().unwrap()) == vec![(0, 2, 3)]).await;
        assert_eq!(own_of(&st.lock().unwrap(), 0), Some(serde_json::Value::Null));
        reg.set_menu(1, 920001, principal("sw-1"), serde_json::json!({ "git.push": {} })).await.unwrap();
        assert_eq!(own_of(&st.lock().unwrap(), 1), Some(serde_json::Value::Null));
        assert_eq!(StandIn::held(&st.lock().unwrap()), vec![(0, 2, 3), (1, 5, 3)]);
        drop(reg);
        let _ = stop_tx.send(true);
        task.await.unwrap();
    }

    /// The limit holds for a part as for grants: a `set` whose line is over it is not sent (the
    /// create fails, the connection stands), and in the sequence of a reconnect such an entry is
    /// cleared and the sequence goes on, the runner's own word on its line and no byte of the part.
    #[tokio::test]
    async fn a_line_over_the_limit_with_a_part_is_not_sent_and_cleared_in_the_sequence() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("register.sock");
        let st = Arc::new(Mutex::new(StandIn::default()));
        let (stop_tx, task) = standin(&sock, &st);
        let huge = OwnPart::of_body(Some(serde_json::json!({ "upstreams": { "search": { "kind": "http", "base": format!("https://{}.", "h".repeat(LINE_MAX)) } } }))).unwrap().unwrap();
        let line = SlotReg { slot: 0, uid: 920000, generation: 1, counts_lost: false, principal: principal("sw-0"), own_grants: vec![], grants: serde_json::json!({}), own: Some(huge.clone()) }.line();
        assert!(serde_json::to_vec(&line).unwrap().len() > LINE_MAX);
        let reg = CapRegistry::new(sock.clone(), Some(crate::linux::euid()));

        // 1. A create's set over the limit: not sent, and the call fails as any registration the
        //    gateway did not take; nothing is written.
        let (err, log) = logged(async {
            reg.set(0, 920000, principal("sw-0"), serde_json::json!({}), OwnArg::Replace(Some(huge.clone()), vec![])).await.unwrap_err()
        })
        .await;
        assert!(matches!(err, SetError::Other(_)) && err.to_string().contains("register.sock set"), "{err}");
        assert!(!log.contains("hhhh"), "{log}");
        {
            let s = st.lock().unwrap();
            assert_eq!(s.conns, vec![vec!["claim"]], "the claim, and no line over the limit");
            assert_eq!(s.over_limit, 0);
            assert!(s.slots.is_empty());
        }

        // 2. In the sequence of a reconnect: cleared at the gateway, the next slot's set goes on,
        //    and the runner's line names the slot and its word alone. (A stand-in of its own: the
        //    registry above still holds the first one's registration, as one runner process would.)
        drop(reg);
        let _ = stop_tx.send(true);
        task.await.unwrap();
        let sock2 = dir.path().join("register2.sock");
        let st2 = Arc::new(Mutex::new(StandIn::default()));
        let (_stop_tx, task) = standin(&sock2, &st2);
        let mut active = BTreeMap::new();
        active.insert(0, SlotReg { slot: 0, uid: 920000, generation: 1, counts_lost: false, principal: principal("sw-0"), own_grants: vec![], grants: serde_json::json!({}), own: Some(huge) });
        active.insert(1, SlotReg { slot: 1, uid: 920001, generation: 1, counts_lost: false, principal: principal("sw-1"), own_grants: vec![], grants: serde_json::json!({ "git.push": {} }), own: None });
        let (res, log) = logged(async { connect_and_claim(&sock2, Some(crate::linux::euid()), 7, &mut active).await }).await;
        let e = res.as_ref().err().map(ToString::to_string);
        assert!(res.is_ok(), "{e:?}");
        let s = st2.lock().unwrap();
        assert_eq!(s.conns[0], vec!["claim", "clear", "set"], "the oversized set is not sent; its slot is cleared, and the next goes on");
        assert_eq!(s.over_limit, 0);
        assert_eq!(refused_slot_lines(&log), vec![refused_slot_line(0, WORD_LINE_TOO_LONG)], "{log}");
        assert!(!log.contains("hhhh"), "{log}");
        drop(res);
        task.abort();
    }

    /// HS-207, the setup its tests share: slots 0 and 1 stand, registered on the first
    /// connection; and the next line of `op` for slot 1 is held unanswered on that same
    /// connection (the connection standing, its reply past the runner's bound). The registry
    /// and the stand-in come back alive for the test to make its call on.
    async fn a_timed_out_call_is_set_up(op: &'static str) -> (Arc<CapRegistry>, Arc<Mutex<StandIn>>, watch::Sender<bool>, tokio::task::JoinHandle<()>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("register.sock");
        let st = Arc::new(Mutex::new(StandIn::default()));
        let (stop_tx, task) = standin(&sock, &st);
        let reg = CapRegistry::new(sock.clone(), Some(crate::linux::euid()));
        reg.set_menu(0, 920000, principal("sw-0"), serde_json::json!({ "git.push": {} })).await.unwrap();
        reg.set_menu(1, 920001, principal("sw-1"), serde_json::json!({ "git.push": {} })).await.unwrap();
        assert_eq!(StandIn::held(&st.lock().unwrap()), vec![(0, 1, 0), (1, 2, 0)]);
        st.lock().unwrap().stall = Some((op, 1));
        (reg, st, stop_tx, task, dir)
    }

    /// HS-207: a reply that does not come in time no longer ends the other slots' calls. A
    /// change of grants for slot 1 times out while slot 0 stands: the runner retires the
    /// connection it was on — another line never written to it or read from it — and the
    /// immediate reconnect's claim, naming slot 0 at its generation and slot 1 not at all, is
    /// answered BEFORE the first connection reaches EOF; then, and only then, the first
    /// connection ends, and slot 1 (which the claim did not name, and the gateway had already
    /// ended at it) goes with it, while slot 0 is served from the new connection on.
    #[tokio::test]
    async fn a_timed_out_reply_holds_the_connection_across_the_reconnect_s_claim_alone() {
        let (reg, st, stop_tx, task, _dir) = a_timed_out_call_is_set_up("set").await;
        let err = reg.set_menu(1, 920001, principal("sw-1"), serde_json::json!({})).await.unwrap_err();
        assert!(err.to_string().contains("timed out"), "{err}");
        // The set too: the runner sends it after it closes the first connection, so the end may be
        // read before it.
        wait_for("the claim answered, then the retired connection's end, and slot 0 set again", || {
            let s = st.lock().unwrap();
            s.events == ["claim0", "claim1", "end0"] && s.conns[1].len() == 2
        }).await;
        {
            let s = st.lock().unwrap();
            assert_eq!(s.claims.last().unwrap()["slots"], serde_json::json!([[0, 1]]), "slot 0 at its generation, slot 1 not named");
            assert_eq!(s.conns.len(), 2, "one reconnect, at once: nothing was opened while the retired connection was held");
            assert_eq!(s.conns[0], vec!["claim", "set", "set", "set"], "the first connection read the timed-out line, and nothing after it");
            assert_eq!(s.conns[1], vec!["claim", "set"], "the claim, then slot 0's set: slot 1 was not set again");
            assert_eq!(StandIn::held(&s), vec![(0, 1, 1)], "slot 0 goes on under the new connection; slot 1 went with the retired connection's end");
        }
        drop(reg);
        let _ = stop_tx.send(true);
        task.await.unwrap();
    }

    /// The same for a `clear` that times out: the slot left `active` at the clear, the claim
    /// names the other slot alone, and the retired connection is closed at the claim's answer.
    #[tokio::test]
    async fn a_timed_out_clear_holds_the_connection_across_the_reconnect_s_claim_alone() {
        let (reg, st, stop_tx, task, _dir) = a_timed_out_call_is_set_up("clear").await;
        let (caps, acked) = reg.clear_status(1).await;
        assert!(!acked, "the clear was never acknowledged");
        assert!(caps.is_empty(), "the clear's answer is as today's: none");
        // The set too: the runner sends it after it closes the first connection, so the end may be
        // read before it.
        wait_for("the claim answered, then the retired connection's end, and slot 0 set again", || {
            let s = st.lock().unwrap();
            s.events == ["claim0", "claim1", "end0"] && s.conns[1].len() == 2
        }).await;
        {
            let s = st.lock().unwrap();
            assert_eq!(s.claims.last().unwrap()["slots"], serde_json::json!([[0, 1]]), "slot 0 at its generation, slot 1 not named");
            assert_eq!(s.conns.len(), 2, "one reconnect, at once");
            assert_eq!(s.conns[0], vec!["claim", "set", "set", "clear"], "the first connection read the clear, and nothing after it");
            assert_eq!(s.conns[1], vec!["claim", "set"]);
            assert_eq!(StandIn::held(&s), vec![(0, 1, 1)], "slot 1 went with the retired connection's end, slot 0 not with it");
        }
        drop(reg);
        let _ = stop_tx.send(true);
        task.await.unwrap();
    }

    /// HS-207, one attempt only: the immediate reconnect's claim is refused, so the retired
    /// connection is closed as soon as that attempt is over, and not later — everything it
    /// held goes with it, the claim having changed nothing: fail closed, as today. The
    /// registry keeps trying from the claim, as it does after any failed one.
    #[tokio::test]
    async fn a_failed_claim_attempt_closes_the_retired_connection_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("register.sock");
        let st = Arc::new(Mutex::new(StandIn::default()));
        let (stop_tx, task) = standin(&sock, &st);
        let reg = CapRegistry::new(sock.clone(), Some(crate::linux::euid()));
        reg.set_menu(0, 920000, principal("sw-0"), serde_json::json!({ "git.push": {} })).await.unwrap();
        reg.set_menu(1, 920001, principal("sw-1"), serde_json::json!({ "git.push": {} })).await.unwrap();
        {
            let mut s = st.lock().unwrap();
            s.stall = Some(("set", 1));
            s.claim_error = Some("claim: refused");
        }
        let err = reg.set_menu(1, 920001, principal("sw-1"), serde_json::json!({})).await.unwrap_err();
        assert!(err.to_string().contains("timed out"), "{err}");
        wait_for("the retired connection closed once the claim attempt failed", || {
            let s = st.lock().unwrap();
            let Some(upto) = s.events.iter().position(|e| e == "end0") else { return false };
            // The end came with the failed attempt, no command after it: after the setup's claim
            // and the attempt's. The loop's own tries, 100 ms apart, may be read before it on a
            // busy machine; a connection held until the next command would never end here.
            s.events[..upto].iter().filter(|e| e.starts_with("claim")).count() >= 2
        }).await;
        {
            let s = st.lock().unwrap();
            assert!(s.slots.is_empty(), "fail closed: the retired connection's slots went with it, the refused claim having changed nothing");
            assert_eq!(s.conns[1], vec!["claim"], "the failed attempt's connection carried the claim alone");
        }
        // And the registry keeps trying from the claim, every try refused, as today.
        wait_for("kept trying from the claim", || st.lock().unwrap().conns.len() >= 4).await;
        drop(reg);
        let _ = stop_tx.send(true);
        task.await.unwrap();
    }
}
