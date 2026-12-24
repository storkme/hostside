//! Detached commands: the agent's to keep (docs/engine.md, *Detached
//! commands*).
//!
//! A plain `exec` is the connection's: the host's going ends it. A detached
//! one (`exec {id, detach: true}`) outlives the connection that started it.
//! Its output goes to a log of its own under the agent's directory on the
//! workspace, `/work/.sb/cmd/<id>/log`, as records ([`crate::cmdlog`]);
//! its end goes to an `exit` file beside it, by a rename after the log is on
//! the disk, so an exit is never seen before its output; and the host follows
//! the output, live, with `attach`, as many times as it likes. The exec's own
//! connection is an attach from the first byte, and **the host's closing it
//! ends nothing**. The process group, the reaper and the halt are as for any
//! command: a detached command still dies at `halt`, and is `lost` at the
//! next boot.
//!
//! What is kept of a command, all root's under `.sb`, which the sandbox user
//! cannot enter; and every path here is opened through directory
//! descriptors, through no symlink, as [`crate::files`] opens an upload's
//! destination:
//!
//! | file | |
//! |---|---|
//! | `start` | `{"started_ms":n,"seq":n}`, written before the command runs |
//! | `log` | the output, as records, by one writer |
//! | `exit` | the end: `{"exit_code":…,"ended_ms":…}`, with `capped` and `log_full` when they apply |
//!
//! A directory without an `exit` at boot is a command the guest ended under:
//! it gets `{"exit_code":null,"lost":true}` there, at that boot, and its log
//! is cut back to its last whole record. The [`KEEP`] most recent commands
//! are kept and older **finished** ones are removed, at boot and when one
//! starts; at most [`RUNNING_MAX`] run at once.
//!
//! Nothing of a command is logged on the console: not its id (the host's,
//! and a name of the broker's), not a byte, not a path of its.

use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender, TryRecvError};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use hostside_proto::frame;
use hostside_proto::proto::{code, id_is_well_formed, ty, Attach, Attached, CmdForget, CmdKill, Wait, DAEMON_ID, DETACHED_MAX};

use crate::cmdlog::{self, LogReader, Next, Outcome, Writer, LOG_MAX, STDERR, STDOUT};
use crate::conn::{read_frame, Conn};
use crate::exec::{self, Checked};
use crate::files::{self, open_beneath};
use crate::state::{State, Work};
use crate::vsock::Stream;

/// How many commands' directories are kept, at most.
pub const KEEP: usize = 64;
/// How many detached commands run at once, at most.
pub const RUNNING_MAX: usize = DETACHED_MAX;
/// The most the logs of finished commands hold on the workspace together;
/// past it the oldest finished go (beside the count of [`KEEP`]).
pub const LOGS_MAX: u64 = 256 << 20;

/// Set when the guest is halting: a detached command's exit file is not
/// written after it (the guest is ending), so the next boot finds the
/// command `lost`, as it finds one the guest ended under in any other way.
/// Set under [`EXIT_LOCK`], which a writer holds from its look at the flag
/// to the exit file's rename: no exit is written once the halt has said so.
static HALTING: AtomicBool = AtomicBool::new(false);
static EXIT_LOCK: Mutex<()> = Mutex::new(());

const START: &CStr = c"start";
const LOG: &CStr = c"log";
const EXIT: &CStr = c"exit";
const EXIT_TMP: &CStr = c"exit.tmp";

/// The guest is halting: what runs ends here, and is `lost` at the next boot.
pub fn halting() {
    let _exit = EXIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    HALTING.store(true, Ordering::SeqCst);
}

fn is_halting() -> bool {
    HALTING.load(Ordering::SeqCst)
}

/// The guest's `oom_kill` count: the times its OOM killer has killed since
/// the boot (`/proc/vmstat`). `None` when it cannot be read.
pub fn oom_kills() -> Option<u64> {
    std::fs::read_to_string("/proc/vmstat").ok().and_then(|t| oom_kills_of(&t))
}

/// [`oom_kills`] over the text of a `/proc/vmstat`.
pub fn oom_kills_of(text: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        (fields.next() == Some("oom_kill")).then(|| fields.next()).flatten()?.parse().ok()
    })
}

/// The guest's wall clock, in ms.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// The end of a command, as its `exit` file and the host's `exit` frame
/// have it. `exit_code` is in every one: the code, 128 and the signal's
/// number, or `null` for a command that was lost or never ran.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Exit {
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lost: Option<bool>,
    /// When it ended, or when its end was written (a lost one's, at the
    /// boot that found it): the guest's wall clock, in ms.
    pub ended_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capped: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_full: Option<bool>,
    /// The guest's OOM killer killed while the command ran (its `oom_kill`
    /// count rose between the command's start and its end): not a proof it
    /// was the one killed, but the guest was out of memory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oom: Option<bool>,
}

impl Exit {
    fn bare(ended_ms: u64) -> Exit {
        Exit {
            exit_code: None,
            code: None,
            signal: None,
            error: None,
            message: None,
            lost: None,
            ended_ms,
            capped: None,
            log_full: None,
            oom: None,
        }
    }

    /// The end the reaper's status says.
    pub fn from_status(status: i32, capped: bool, log_full: bool, ended_ms: u64) -> Exit {
        let mut e = if libc::WIFEXITED(status) {
            let code = libc::WEXITSTATUS(status);
            Exit { exit_code: Some(code), code: Some(code), ..Exit::bare(ended_ms) }
        } else if libc::WIFSIGNALED(status) {
            let sig = libc::WTERMSIG(status);
            Exit {
                exit_code: Some(128 + sig),
                signal: Some(exec::signal_name(sig).to_string()),
                ..Exit::bare(ended_ms)
            }
        } else {
            Exit {
                error: Some("spawn".into()),
                message: Some("the command ended without a status".into()),
                ..Exit::bare(ended_ms)
            }
        };
        e.capped = capped.then_some(true);
        e.log_full = log_full.then_some(true);
        e
    }

    /// The end of a command the guest ended under.
    pub fn lost(ended_ms: u64) -> Exit {
        Exit { lost: Some(true), ..Exit::bare(ended_ms) }
    }

    pub fn is_lost(&self) -> bool {
        self.lost == Some(true)
    }
}

/// A command's `start` file: when it started, and its number.
#[derive(Serialize, Deserialize, PartialEq, Eq, Debug)]
pub struct Start {
    pub started_ms: u64,
    /// The command's number: one more than the highest the workspace had,
    /// so "most recent" is the same whatever the guest's clock did between
    /// two boots (0 for a `start` written before there were numbers).
    #[serde(default)]
    pub seq: u64,
}

/// What the threads that keep a command share.
struct Inner {
    pid: Option<libc::pid_t>,
    /// Set once the exit file is written (or read at boot): the command is finished.
    finished: Option<Exit>,
    /// The host signalled before the pid was known: the parent signals.
    signal_pending: Option<i32>,
    /// A SIGKILL has been sent to the command's process group.
    killed: bool,
    /// Wakes the writer when SIGKILL is sent so it can start the grace once reaped.
    kill_wake: Option<SyncSender<Chunk>>,
    /// The start was undone before anything ran: the writer ends without an exit file.
    aborted: bool,
    /// The guest's `oom_kill` count when the command started, if it could be read.
    oom_kills_at_start: Option<u64>,
}

impl Inner {
    /// Notes that `sig` was just sent to the command's process group. On the
    /// first `SIGKILL`, returns the writer's wake channel if one is registered.
    fn mark_killed(&mut self, sig: i32) -> Option<SyncSender<Chunk>> {
        if sig == libc::SIGKILL {
            let first = !self.killed;
            self.killed = true;
            if first {
                return self.kill_wake.clone();
            }
        }
        None
    }
}

/// One detached command, as the agent holds it: running or finished, of
/// this boot or of an earlier one.
pub struct Cmd {
    id: String,
    started_ms: u64,
    seq: u64,
    /// Started in this boot: its pid is a process of this guest, and its
    /// log's counts are the writer's, live. One of an earlier boot is read
    /// from its files, once ([`Cmd::measure`]).
    live: bool,
    inner: Mutex<Inner>,
    out_bytes: AtomicU64,
    file_len: AtomicU64,
    measured: Mutex<Option<(u64, u64)>>,
    /// Its directory, once made or read: every file of the command is opened through it.
    dir: OnceLock<OwnedFd>,
    /// The writing ends of the pipes the followers wait on: woken at every record and at the end.
    waiters: Mutex<Vec<RawFd>>,
    /// The table it is in: a command that ends prunes it.
    registry: Weak<Registry>,
}

impl Cmd {
    fn new(id: &str, started_ms: u64, live: bool) -> Cmd {
        Cmd {
            id: id.to_string(),
            started_ms,
            seq: 0,
            live,
            inner: Mutex::new(Inner {
                pid: None,
                finished: None,
                signal_pending: None,
                killed: false,
                kill_wake: None,
                aborted: false,
                oom_kills_at_start: None,
            }),
            out_bytes: AtomicU64::new(0),
            file_len: AtomicU64::new(0),
            measured: Mutex::new(None),
            dir: OnceLock::new(),
            waiters: Mutex::new(Vec::new()),
            registry: Weak::new(),
        }
    }

    /// The command's directory, as the agent opened it: made for a start,
    /// read at a boot. What the command's files are opened through.
    fn set_dir(&self, dir: OwnedFd) {
        let _ = self.dir.set(dir);
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    /// Started in this boot.
    #[cfg(test)]
    pub fn live(&self) -> bool {
        self.live
    }

    pub fn started_ms(&self) -> u64 {
        self.started_ms
    }

    /// The command's number: one more than the last, over the workspace's life.
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// The pid the command runs as, in this guest: `None` for one of an earlier boot.
    pub fn pid(&self) -> Option<u32> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).pid.map(|p| p as u32)
    }

    /// The command's end, once it has one.
    pub fn exit(&self) -> Option<Exit> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).finished.clone()
    }

    pub fn is_finished(&self) -> bool {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).finished.is_some()
    }

    fn is_aborted(&self) -> bool {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).aborted
    }

    fn is_killed(&self) -> bool {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).killed
    }

    /// Creates the bounded chunk channel between this command's pipe readers
    /// and its writer, and keeps a wake handle so `SIGKILL` wakes the writer
    /// even while every pipe is silent.
    fn channel(&self) -> (SyncSender<Chunk>, Receiver<Chunk>) {
        let (tx, rx) = sync_channel::<Chunk>(8);
        let already_killed = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if !inner.aborted && inner.finished.is_none() {
                inner.kill_wake = Some(tx.clone());
            }
            inner.killed
        };
        if already_killed {
            let _ = tx.try_send(Chunk::Wake);
        }
        (tx, rx)
    }

    fn clear_kill_wake(&self) {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).kill_wake = None;
    }

    fn abort(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.aborted = true;
        inner.kill_wake = None;
    }

    /// The command runs: what was asked of it before the pid was known
    /// (a signal of the host's) is done now.
    fn set_pid(&self, pid: libc::pid_t) {
        let wake = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.pid = Some(pid);
            let sig = inner.signal_pending;
            inner.signal_pending = None;
            if let Some(sig) = sig {
                unsafe {
                    libc::kill(-pid, sig);
                }
                inner.mark_killed(sig)
            } else {
                None
            }
        };
        if let Some(tx) = wake {
            let _ = tx.try_send(Chunk::Wake);
        }
    }

    /// Signals the command's process group; before the pid is known the
    /// signal is kept for it. `false` when nothing runs here for it:
    /// finished, or of an earlier boot.
    pub fn signal(&self, sig: i32) -> bool {
        let wake = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if inner.finished.is_some() || !self.live {
                return false;
            }
            match inner.pid {
                Some(pid) => {
                    unsafe {
                        libc::kill(-pid, sig);
                    }
                    inner.mark_killed(sig)
                }
                None => {
                    inner.signal_pending = Some(sig);
                    None
                }
            }
        };
        if let Some(tx) = wake {
            let _ = tx.try_send(Chunk::Wake);
        }
        true
    }

    /// The guest's `oom_kill` count as the command starts.
    fn set_oom_kills_at_start(&self, n: Option<u64>) {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).oom_kills_at_start = n;
    }

    /// Whether the guest's OOM killer killed while the command ran, when
    /// both ends of its run could be read.
    fn oom_while_it_ran(&self) -> bool {
        let at_start = self.inner.lock().unwrap_or_else(|e| e.into_inner()).oom_kills_at_start;
        match (at_start, oom_kills()) {
            (Some(a), Some(b)) => b > a,
            _ => false,
        }
    }

    /// The log's size on the workspace: the file's, headers and all.
    fn log_size(&self) -> io::Result<u64> {
        let dir = self.dir.get().ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no directory yet"))?;
        let file = files::open_regular(dir.as_raw_fd(), LOG)?;
        Ok(file.metadata()?.len())
    }

    /// The writer's progress: what a reader may read, and how much output that is.
    fn progress(&self, out_bytes: u64, file_len: u64) {
        self.out_bytes.store(out_bytes, Ordering::SeqCst);
        self.file_len.store(file_len, Ordering::SeqCst);
    }

    /// The length of the log a reader may read to: after its last whole record.
    pub fn limit(&self) -> io::Result<u64> {
        if self.live {
            return Ok(self.file_len.load(Ordering::SeqCst));
        }
        Ok(self.measure()?.1)
    }

    /// The output bytes logged so far (headers never counted).
    pub fn bytes(&self) -> io::Result<u64> {
        if self.live {
            return Ok(self.out_bytes.load(Ordering::SeqCst));
        }
        Ok(self.measure()?.0)
    }

    /// A command of an earlier boot: its log read once, for its counts.
    fn measure(&self) -> io::Result<(u64, u64)> {
        let mut slot = self.measured.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(found) = *slot {
            return Ok(found);
        }
        let found = match self.open_log() {
            Ok(file) => LogReader::new(file).scan(u64::MAX)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => (0, 0),
            Err(e) => return Err(e),
        };
        self.out_bytes.store(found.0, Ordering::SeqCst);
        self.file_len.store(found.1, Ordering::SeqCst);
        *slot = Some(found);
        Ok(found)
    }

    /// Marked measured without a read: the boot's scan had the log already.
    fn set_measured(&self, found: (u64, u64)) {
        self.out_bytes.store(found.0, Ordering::SeqCst);
        self.file_len.store(found.1, Ordering::SeqCst);
        *self.measured.lock().unwrap_or_else(|e| e.into_inner()) = Some(found);
    }

    /// The end, once the exit file is written (this boot) or read (a boot).
    /// A command of this boot prunes the table as it ends (`prune`); the
    /// boot's load prunes once, after all are in.
    fn finish(&self, exit: Exit, prune: bool) {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).finished = Some(exit);
        self.notify();
        if prune {
            if let Some(registry) = self.registry.upgrade() {
                registry.pruned_at_end();
            }
        }
    }

    fn register(&self, wake: RawFd) {
        self.waiters.lock().unwrap_or_else(|e| e.into_inner()).push(wake);
    }

    fn unregister(&self, wake: RawFd) {
        self.waiters.lock().unwrap_or_else(|e| e.into_inner()).retain(|fd| *fd != wake);
    }

    /// Wakes every follower. The lock is held over the writes: a follower
    /// takes its pipe away under the same lock before it closes it, so no
    /// byte goes to a descriptor another thread has taken over in between.
    /// The pipes do not block (a full one drops its byte: the follower looks
    /// again before it sleeps).
    fn notify(&self) {
        let fds = self.waiters.lock().unwrap_or_else(|e| e.into_inner());
        for fd in fds.iter() {
            unsafe {
                libc::write(*fd, b"\x01".as_ptr() as *const _, 1);
            }
        }
    }

    /// The command's log, for reading, through its directory.
    fn open_log(&self) -> io::Result<File> {
        let dir = self.dir.get().ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no directory yet"))?;
        files::open_regular(dir.as_raw_fd(), LOG)
    }
}

/// Every command the agent has: the host's table of them, in memory. Every
/// command has a **number** ([`Cmd::seq`]), one more than the last: the
/// order of the table is by it, newest first, and the clock has no say in
/// it (a guest's clock at a boot is the hypervisor's, and may differ from
/// the last boot's). Pruned ([`Registry::prune`]) at a boot, when a command
/// starts and when one ends, so the finished logs on the workspace stay
/// within [`KEEP`] and [`LOGS_MAX`] at every moment but while one runs.
pub struct Registry {
    map: Mutex<HashMap<String, Arc<Cmd>>>,
    next_seq: AtomicU64,
    /// The bytes of finished logs kept, at most: [`LOGS_MAX`]; a test may lower it.
    logs_max: AtomicU64,
}

impl Default for Registry {
    fn default() -> Registry {
        Registry { map: Mutex::new(HashMap::new()), next_seq: AtomicU64::new(0), logs_max: AtomicU64::new(LOGS_MAX) }
    }
}

/// Newest first: by number; by the clock among those without one.
fn newest_first(a: &Arc<Cmd>, b: &Arc<Cmd>) -> std::cmp::Ordering {
    (b.seq, b.started_ms).cmp(&(a.seq, a.started_ms))
}

/// Why a detached exec was refused its id.
#[derive(Debug, PartialEq, Eq)]
pub enum Why {
    /// A command of this guest has the id already.
    Used,
    /// [`RUNNING_MAX`] run already.
    TooMany,
}

impl Registry {
    /// The table, shared: every command of it holds a weak handle, to prune when it ends.
    pub fn new() -> Arc<Registry> {
        Arc::new(Registry::default())
    }

    pub fn get(&self, id: &str) -> Option<Arc<Cmd>> {
        self.map.lock().unwrap_or_else(|e| e.into_inner()).get(id).cloned()
    }

    pub fn len(&self) -> usize {
        self.map.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// How many run now: no exit yet.
    pub fn running(&self) -> usize {
        self.map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|c| !c.is_finished())
            .count()
    }

    /// Every command, newest first: by number, and by the clock among those
    /// with none (a `start` of before there were numbers).
    pub fn all(&self) -> Vec<Arc<Cmd>> {
        let mut all: Vec<Arc<Cmd>> = self.map.lock().unwrap_or_else(|e| e.into_inner()).values().cloned().collect();
        all.sort_by(newest_first);
        all
    }

    /// Where the numbers of this boot's commands start: one past the
    /// highest the workspace has. Called once, at boot, after the load.
    fn set_next_seq(&self, next: u64) {
        self.next_seq.store(next, Ordering::SeqCst);
    }

    /// A command of an earlier boot, put in the table with its number.
    fn insert(self: &Arc<Self>, id: &str, started_ms: u64, seq: u64) -> Arc<Cmd> {
        let cmd = Arc::new(Cmd { seq, registry: Arc::downgrade(self), ..Cmd::new(id, started_ms, false) });
        self.map.lock().unwrap_or_else(|e| e.into_inner()).insert(id.to_string(), Arc::clone(&cmd));
        cmd
    }

    /// A running command under `id`, if the id is free and fewer than
    /// [`RUNNING_MAX`] run: both judged together.
    fn reserve(self: &Arc<Self>, id: &str, started_ms: u64) -> Result<Arc<Cmd>, Why> {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if map.contains_key(id) {
            return Err(Why::Used);
        }
        if map.values().filter(|c| !c.is_finished()).count() >= RUNNING_MAX {
            return Err(Why::TooMany);
        }
        let seq = self.next_seq.fetch_add(1, Ordering::SeqCst);
        let cmd = Arc::new(Cmd { seq, registry: Arc::downgrade(self), ..Cmd::new(id, started_ms, true) });
        map.insert(id.to_string(), Arc::clone(&cmd));
        Ok(cmd)
    }

    /// A reservation undone: nothing of the command was kept.
    fn unreserve(&self, id: &str) {
        self.map.lock().unwrap_or_else(|e| e.into_inner()).remove(id);
    }

    /// Takes a finished command out of the table.
    fn take(&self, id: &str) -> Option<Arc<Cmd>> {
        self.map.lock().unwrap_or_else(|e| e.into_inner()).remove(id)
    }

    /// The oldest finished commands past the [`keep`] most recent, and past
    /// [`logs_max`] bytes of finished logs, taken out of the table: what is
    /// kept is the newest (by number), and their directories are the
    /// caller's to remove. A running one is never taken or counted, whatever
    /// its age or size.
    fn prune_with(&self, keep: usize, logs_max: u64) -> Vec<Arc<Cmd>> {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        let mut all: Vec<Arc<Cmd>> = map.values().cloned().collect();
        all.sort_by(newest_first);
        // The newest finished logs are kept while they are fewer than `keep`
        // and their bytes within `logs_max`; from the first one that is not,
        // every finished one older than it goes, be it ever so small: the
        // oldest go first, and what is kept is the newest, whole.
        let mut kept_bytes = 0u64;
        let mut past = false;
        let mut taken = Vec::new();
        for (i, cmd) in all.iter().enumerate() {
            if !cmd.is_finished() {
                continue;
            }
            let size = cmd.log_size().unwrap_or(0);
            if !past && i < keep && kept_bytes + size <= logs_max {
                kept_bytes += size;
                continue;
            }
            past = true;
            if map.remove(&cmd.id).is_some() {
                taken.push(Arc::clone(cmd));
            }
        }
        taken.reverse(); // the oldest first: the order they go in
        taken
    }

    /// [`Self::prune_with`] at the spec's bounds: [`KEEP`] most recent, [`LOGS_MAX`] bytes.
    fn prune(&self, keep: usize) -> Vec<Arc<Cmd>> {
        self.prune_with(keep, self.logs_max.load(Ordering::SeqCst))
    }

    /// A test's bound in place of [`LOGS_MAX`].
    #[cfg(test)]
    fn set_logs_max(&self, bytes: u64) {
        self.logs_max.store(bytes, Ordering::SeqCst);
    }

    /// The prune at a command's end: the oldest finished past the bounds
    /// go, their directories with them. Said on the console as the boot's is.
    fn pruned_at_end(&self) {
        for cmd in self.prune(KEEP) {
            if let Err(e) = remove_cmd(cmd.id()) {
                crate::log!("commands: a directory not removed ({})", e.kind());
            }
        }
    }
}

// ---------------------------------------------------------------- the files, through descriptors

/// `/work/.sb/cmd`: the agent's directory of commands, opened through
/// `/work`'s descriptor, under no symlink. Made when `make` and not there.
pub fn open_cmd_dir(make: bool) -> io::Result<OwnedFd> {
    let work = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY).open("/work")?;
    let work = OwnedFd::from(work);
    loop {
        match open_beneath(work.as_raw_fd(), c".sb/cmd", libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC, 0) {
            Ok(fd) => return Ok(fd),
            Err(e) if e.kind() == io::ErrorKind::NotFound && make => {
                let rc = unsafe { libc::mkdirat(work.as_raw_fd(), c".sb/cmd".as_ptr(), 0o700) };
                if rc < 0 {
                    let e = io::Error::last_os_error();
                    if e.kind() != io::ErrorKind::AlreadyExists {
                        return Err(e);
                    }
                }
            }
            Err(e) => return Err(e),
        }
    }
}

/// A command's directory under the commands' directory, through no symlink:
/// not one, or not a directory, and it is not opened.
fn open_dir_in(cmds: RawFd, id: &CStr) -> io::Result<OwnedFd> {
    open_beneath(cmds, id, libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC, 0)
}

/// A file of a command's directory, read whole; `None` when it is not there.
fn read_in(dir: RawFd, name: &CStr) -> io::Result<Option<Vec<u8>>> {
    let mut file = match files::open_regular(dir, name) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}

/// A file made and written once, as a command's `start`.
fn create_in(dir: RawFd, name: &CStr, bytes: &[u8], mode: libc::mode_t) -> io::Result<()> {
    let mut file = File::from(open_beneath(
        dir,
        name,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
        mode,
    )?);
    file.write_all(bytes)
}

/// The exit file: written whole beside the log, put on the disk, then
/// renamed over `exit`, so it is seen only whole, and only after the log is.
fn write_exit(dir: RawFd, exit: &Exit) -> io::Result<()> {
    let json = serde_json::to_vec(exit).map_err(|_| io::Error::other("json"))?;
    unsafe {
        libc::unlinkat(dir, EXIT_TMP.as_ptr(), 0);
    }
    create_in(dir, EXIT_TMP, &json, 0o600)?;
    let tmp = open_beneath(dir, EXIT_TMP, libc::O_RDONLY | libc::O_CLOEXEC, 0)?;
    sync_fd(tmp.as_raw_fd())?;
    let rc = unsafe { libc::renameat(dir, EXIT_TMP.as_ptr(), dir, EXIT.as_ptr()) };
    if rc < 0 {
        let e = io::Error::last_os_error();
        unsafe {
            libc::unlinkat(dir, EXIT_TMP.as_ptr(), 0);
        }
        return Err(e);
    }
    sync_fd(dir)
}

fn sync_fd(fd: RawFd) -> io::Result<()> {
    if unsafe { libc::fsync(fd) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// A command's directory removed, with the agent's files in it.
fn remove_in(cmds: RawFd, id: &CStr) -> io::Result<()> {
    let dir = match open_dir_in(cmds, id) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) if files::is_in_the_way(&e) => return Ok(()),
        Err(e) => return Err(e),
    };
    for name in [LOG, START, EXIT, EXIT_TMP] {
        unsafe {
            libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0);
        }
    }
    if unsafe { libc::unlinkat(cmds, id.as_ptr(), libc::AT_REMOVEDIR) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn remove_cmd(id: &str) -> io::Result<()> {
    let name = CString::new(id.as_bytes()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL"))?;
    remove_in(open_cmd_dir(false)?.as_raw_fd(), &name)
}

/// The names in a directory, by its descriptor, from its start: `.` and
/// `..` left out.
fn names_in(dir: RawFd) -> io::Result<Vec<CString>> {
    unsafe {
        libc::lseek(dir, 0, libc::SEEK_SET);
    }
    let dup = unsafe { libc::fcntl(dir, libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(io::Error::last_os_error());
    }
    let d = unsafe { libc::fdopendir(dup) };
    if d.is_null() {
        let e = io::Error::last_os_error();
        unsafe {
            libc::close(dup);
        }
        return Err(e);
    }
    let mut names = Vec::new();
    loop {
        let entry = unsafe { libc::readdir(d) };
        if entry.is_null() {
            break;
        }
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_owned();
        let bytes = name.to_bytes();
        if bytes != b"." && bytes != b".." {
            names.push(name);
        }
    }
    unsafe {
        libc::closedir(d);
    }
    Ok(names)
}

// ---------------------------------------------------------------- at boot

/// At boot: every command's directory under `/work/.sb/cmd` read into the
/// table; each without an `exit` marked `lost` (and its log cut back to its
/// last whole record) when the workspace is writable; the oldest finished
/// ones past [`KEEP`] removed. Nothing here is a boot's failure: without a
/// readable directory the table is empty.
pub fn boot(state: &State) {
    let work = state.work();
    if work == Work::None {
        return;
    }
    let rw = work == Work::Rw;
    match open_cmd_dir(rw).and_then(|cmds| scan_in(cmds.as_raw_fd(), rw, &state.cmds)) {
        Ok((kept, lost, pruned, never)) => {
            let never = if never > 0 { format!(", {never} never started, removed") } else { String::new() };
            crate::log!("commands at boot: {kept} kept, {lost} lost, {pruned} pruned{never}");
        }
        Err(e) => {
            crate::log!("commands at boot: none read ({}); none is listed until the next boot", e.kind());
        }
    }
}

/// What [`scan_in`] found: kept, lost, pruned, never started.
type Scanned = (usize, usize, usize, usize);

fn scan_in(cmds: RawFd, rw: bool, reg: &Arc<Registry>) -> io::Result<Scanned> {
    let mut lost_n = 0;
    let mut never = 0;
    let mut found = Vec::new();
    for name in names_in(cmds)? {
        let Ok(name) = name.to_str() else { continue };
        if !id_is_well_formed(name) {
            continue; // not a command's: left alone
        }
        let cname = CString::new(name).unwrap();
        let Ok(dir) = open_dir_in(cmds, &cname) else {
            continue; // not a directory, or no longer there: left alone
        };
        match load_in(dir.as_raw_fd(), rw) {
            Ok(Some(loaded)) => found.push((name.to_string(), loaded, dir)),
            Ok(None) => {
                // No `start`: nothing ran under it (the guest ended between
                // the two). Removed, and nothing of it is listed.
                never += 1;
                if rw {
                    let _ = remove_in(cmds, &cname);
                }
            }
            Err(e) => crate::log!("commands at boot: a directory not read ({})", e.kind()),
        }
    }
    // The clock orders those of one boot; the numbers, kept on the disk, order the boots.
    found.sort_by_key(|(_, l, _)| (l.start.started_ms, l.start.seq));
    let highest = found.iter().map(|(_, l, _)| l.start.seq).max().unwrap_or(0);
    for (name, loaded, dir) in found {
        let cmd = reg.insert(&name, loaded.start.started_ms, loaded.start.seq);
        cmd.set_dir(dir);
        if loaded.exit.is_lost() {
            lost_n += 1;
        }
        if let Some(m) = loaded.measured {
            cmd.set_measured(m);
        }
        cmd.finish(loaded.exit, false);
    }
    reg.set_next_seq(highest + 1);
    let pruned = prune_quiet(cmds, rw, reg);
    Ok((reg.len(), lost_n, pruned, never))
}

struct Loaded {
    start: Start,
    exit: Exit,
    /// The log's counts, when the boot read it (a lost one's).
    measured: Option<(u64, u64)>,
}

/// One command's directory: `None` when nothing ran under it (no `start`
/// that reads). Without an `exit`, the guest ended under it: its log is cut
/// back to its last whole record and a `lost` end written (`rw`).
fn load_in(dir: RawFd, rw: bool) -> io::Result<Option<Loaded>> {
    let Some(bytes) = read_in(dir, START)? else { return Ok(None) };
    let Ok(start) = serde_json::from_slice::<Start>(&bytes) else { return Ok(None) };
    let exit = match read_in(dir, EXIT)? {
        Some(bytes) => serde_json::from_slice::<Exit>(&bytes).ok(),
        None => None,
    };
    if let Some(exit) = exit {
        return Ok(Some(Loaded { start, exit, measured: None }));
    }
    // Read, and cut back when the disk is writable (a read-only descriptor cannot be truncated).
    let measured = match files::open_regular_mode(dir, LOG, rw) {
        Ok(file) => {
            let mut rd = LogReader::new(file.try_clone()?);
            let found = rd.scan(u64::MAX)?;
            if rw && file.metadata()?.len() > found.1 {
                file.set_len(found.1)?;
                let _ = file.sync_all();
            }
            found
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => (0, 0),
        Err(e) => return Err(e),
    };
    let exit = Exit::lost(now_ms());
    if rw {
        write_exit(dir, &exit)?;
    }
    Ok(Some(Loaded { start, exit, measured: Some(measured) }))
}

/// The oldest finished commands past [`KEEP`] taken out of the table, their
/// directories removed with them. A read-only workspace keeps them all.
fn prune_quiet(cmds: RawFd, rw: bool, reg: &Registry) -> usize {
    if !rw {
        return 0;
    }
    let mut n = 0;
    for cmd in reg.prune(KEEP) {
        let removed = CString::new(cmd.id.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL"))
            .and_then(|c| remove_in(cmds, &c));
        match removed {
            Ok(()) => n += 1,
            Err(e) => crate::log!("commands: a directory not removed ({})", e.kind()),
        }
    }
    n
}

/// At a start: the table pruned, and the directories of those it let go.
fn prune_at_start(state: &State) -> usize {
    let pruned = state.cmds.prune(KEEP);
    for cmd in &pruned {
        if let Err(e) = remove_cmd(cmd.id()) {
            crate::log!("commands: a directory not removed ({})", e.kind());
        }
    }
    pruned.len()
}

// ---------------------------------------------------------------- the frames

/// A refusal: the code and its message.
type Refused = (&'static str, String);

fn io_error(what: &'static str) -> impl Fn(io::Error) -> Refused {
    move |e: io::Error| (code::IO_ERROR, format!("{what}: {}", e.kind()))
}

/// `attach`: `attached`, then the output from the point asked for, live
/// while the command runs, then `exit`. The host's going ends nothing.
pub fn attach(conn: &Arc<Conn>, mut reader: Stream, req: Attach, state: &Arc<State>) {
    if let Err((c, m)) = attach_from(conn, &mut reader, &req, state) {
        conn.refuse(c, m);
    }
    conn.close();
}

/// The command an `attach` names: the daemon's log under its reserved id (`daemon`, this
/// boot's, if it has one), else the table's.
fn find_cmd(state: &State, id: &str, daemon: Option<Arc<Cmd>>) -> Option<Arc<Cmd>> {
    if id == DAEMON_ID {
        daemon
    } else {
        state.cmds.get(id)
    }
}

fn attach_from(conn: &Arc<Conn>, reader: &mut Stream, req: &Attach, state: &Arc<State>) -> Result<(), Refused> {
    // The daemon's output is read as a command's log, under its reserved id.
    let cmd = find_cmd(state, &req.id, daemon())
        .ok_or_else(|| (code::NO_SUCH_COMMAND, "no command of this guest has that id".to_string()))?;
    let bytes = cmd.bytes().map_err(io_error("the log"))?;
    let from = match (req.offset, req.tail) {
        (Some(offset), None) => offset.min(bytes),
        (None, Some(tail)) => bytes.saturating_sub(tail),
        (None, None) => 0,
        (Some(_), Some(_)) => {
            return Err((code::BAD_REQUEST, "offset and tail together: one of the two".to_string()))
        }
    };
    let running = !cmd.is_finished();
    let mut rd = LogReader::new(cmd.open_log().map_err(io_error("the log"))?);
    let limit = cmd.limit().map_err(io_error("the log"))?;
    let found = rd.locate(from, limit).map_err(io_error("the log"))?;
    match found.mid {
        Some((stream, left)) => rd.start_mid(stream, left, found.file_pos),
        None => rd.seek(found.file_pos),
    }
    conn.send_json(ty::ATTACHED, &Attached { offset: found.offset, size: bytes, running })
        .map_err(io_error("attached"))?;
    crate::log!("attach to a{} command", if running { " running" } else { " finished" });
    follow(conn, reader, &cmd, &mut rd).map_err(io_error("the log"))
}

#[derive(Serialize)]
struct Entry {
    id: String,
    running: bool,
    pid: Option<u32>,
    started_ms: u64,
    bytes: u64,
    exit: Option<Exit>,
}

#[derive(Serialize)]
struct CmdList {
    cmds: Vec<Entry>,
}

/// `cmds`: every command the agent has, newest first.
pub fn list(conn: &Arc<Conn>, state: &Arc<State>) {
    let mut cmds = Vec::new();
    for cmd in state.cmds.all() {
        let bytes = match cmd.bytes() {
            Ok(b) => b,
            Err(e) => return conn.refuse(code::IO_ERROR, format!("a log cannot be read: {}", e.kind())),
        };
        let exit = cmd.exit();
        cmds.push(Entry {
            id: cmd.id().to_string(),
            running: exit.is_none(),
            pid: cmd.pid(),
            started_ms: cmd.started_ms(),
            bytes,
            exit,
        });
    }
    let _ = conn.send_json(ty::CMD_LIST, &CmdList { cmds });
}

/// `cmd_kill`: a running command's process group is signalled (`SIGKILL` by
/// default); a finished one is left as it is.
pub fn kill(conn: &Arc<Conn>, req: CmdKill, state: &Arc<State>) {
    let Some(cmd) = state.cmds.get(&req.id) else {
        return conn.refuse(code::NO_SUCH_COMMAND, "no command of this guest has that id");
    };
    let running = cmd.signal(exec::signal_named(&req.signal));
    if running {
        crate::log!("a detached command signalled by the host");
    }
    let _ = conn.send_json(ty::OK, &serde_json::json!({ "running": running }));
}

/// `cmd_forget`: a finished command's directory removed (a running one is
/// `bad_request`: it is ended by `cmd_kill`, and forgotten after).
pub fn forget(conn: &Arc<Conn>, req: CmdForget, state: &Arc<State>) {
    let Some(cmd) = state.cmds.get(&req.id) else {
        return conn.refuse(code::NO_SUCH_COMMAND, "no command of this guest has that id");
    };
    if !cmd.is_finished() {
        return conn.refuse(code::BAD_REQUEST, "the command still runs");
    }
    if state.work() != Work::Rw {
        return conn.refuse(code::WORK_UNAVAILABLE, "the workspace is not writable: nothing is removed on it");
    }
    if let Err(e) = remove_cmd(&req.id) {
        return conn.refuse(code::IO_ERROR, format!("the command's directory: {}", e.kind()));
    }
    state.cmds.take(&req.id);
    crate::log!("a detached command forgotten");
    let _ = conn.send_json(ty::OK, &serde_json::json!({}));
}

/// `wait {id}`: the command's `exit` when it ends, at once if it has; no
/// output. The host's going ends nothing.
pub fn wait(conn: &Arc<Conn>, mut reader: Stream, req: Wait, state: &Arc<State>) {
    let Some(cmd) = state.cmds.get(&req.id) else {
        conn.refuse(code::NO_SUCH_COMMAND, "no command of this guest has that id");
        return;
    };
    if let Err((c, m)) = wait_for(conn, &mut reader, &cmd) {
        conn.refuse(c, m);
    }
    conn.close();
}

fn wait_for(conn: &Arc<Conn>, reader: &mut Stream, cmd: &Arc<Cmd>) -> Result<(), Refused> {
    let running = !cmd.is_finished();
    let (wake_r, wake_w) = wake_pipe().map_err(io_error("a pipe"))?;
    cmd.register(wake_w.as_raw_fd());
    let waited = wait_loop(conn, reader, cmd, wake_r.as_raw_fd());
    cmd.unregister(wake_w.as_raw_fd());
    if running {
        crate::log!("wait on a running command");
    }
    waited.map_err(io_error("wait"))
}

fn wait_loop(conn: &Arc<Conn>, reader: &mut Stream, cmd: &Arc<Cmd>, wake: RawFd) -> io::Result<()> {
    loop {
        if let Some(exit) = cmd.exit() {
            return conn.send_json(ty::EXIT, &exit).map(|_| ());
        }
        match wait_on(reader, wake) {
            Some(Waited::Woken) | Some(Waited::Host) => {}
            None => return Ok(()), // the host is gone: nothing ends
        }
    }
}

// ---------------------------------------------------------------- the detached exec

/// What a pipe's reader hands the writer.
enum Chunk {
    Bytes(u8, Vec<u8>),
    End(u8),
    /// Sent by `Cmd::signal`/`Cmd::set_pid` on `SIGKILL` to wake a quiet writer.
    Wake,
}

/// `exec {id, detach: true}`: the command is started under its id and kept
/// by the agent whatever the host does; the connection answers `started`
/// and then follows the output from the first byte. The host's closing it
/// ends nothing. Everything that can fail is done before the fork, and a
/// fault there undoes the whole: the id stays free, nothing is kept.
pub fn spawn(conn: Arc<Conn>, mut reader: Stream, req: &Checked, state: &Arc<State>) {
    if let Err((c, m)) = start(&conn, &mut reader, req, state) {
        conn.refuse(c, m);
    }
    conn.close();
}

fn start(conn: &Arc<Conn>, reader: &mut Stream, req: &Checked, state: &Arc<State>) -> Result<(), Refused> {
    let Some(id) = req.id.as_deref() else {
        return Err((code::BAD_REQUEST, "a detached exec needs an id".to_string()));
    };
    if id == DAEMON_ID {
        return Err((code::BAD_REQUEST, "the id is reserved for the daemon's log".to_string()));
    }
    if state.work() != Work::Rw {
        return Err((code::WORK_UNAVAILABLE, "a detached command needs a writable workspace".to_string()));
    }
    let cmd = match state.cmds.reserve(id, now_ms()) {
        Ok(cmd) => cmd,
        Err(Why::Used) => {
            return Err((code::BAD_REQUEST, "the id is that of a command this guest already has".to_string()))
        }
        Err(Why::TooMany) => {
            return Err((code::TOO_MANY, format!("{RUNNING_MAX} detached commands run already; the most is {RUNNING_MAX}")))
        }
    };
    let started_ms = cmd.started_ms();
    let seq = cmd.seq();
    prune_at_start(state);
    let undo = |why: Refused| -> Result<(), Refused> {
        state.cmds.unreserve(id);
        let _ = remove_cmd(id);
        Err(why)
    };
    // The command's directory, its start file and its log: root's, through descriptors.
    let (dir, log) = match place(id, started_ms, seq) {
        Ok(kept) => kept,
        Err(why) => return undo(why),
    };
    let opened = match dir.try_clone() {
        Ok(fd) => fd,
        Err(e) => return undo(io_error("the command's directory")(e)),
    };
    cmd.set_dir(opened);
    let null = match File::open("/dev/null") {
        Ok(f) => f,
        Err(e) => return undo((code::SPAWN, format!("/dev/null: {e}"))),
    };
    let (out_r, out_w) = match exec::pipe() {
        Ok(p) => p,
        Err(e) => return undo((code::SPAWN, format!("stdout pipe: {e}"))),
    };
    let (err_r, err_w) = match exec::pipe() {
        Ok(p) => p,
        Err(e) => {
            close(out_r);
            close(out_w);
            return undo((code::SPAWN, format!("stderr pipe: {e}")));
        }
    };
    let (tx, rx) = cmd.channel();
    let (status_tx, status_rx) = sync_channel::<i32>(1);
    // Every thread of the command is there before anything runs: after the
    // fork nothing can fail. A thread that could not start takes its pipe with it.
    let kept = Arc::clone(&cmd);
    let writer = std::thread::Builder::new()
        .spawn(move || writer_thread(kept, Writer::new(log), dir, rx, status_rx));
    let out = reader_thread(out_r, STDOUT, tx.clone());
    let err = reader_thread(err_r, STDERR, tx);
    let failed = writer.as_ref().err().or(out.as_ref().err()).or(err.as_ref().err());
    if let Some(e) = failed {
        cmd.abort();
        close(out_w);
        close(err_w);
        drop(status_tx);
        return undo((code::SPAWN, format!("a thread of the command: {e}")));
    }
    cmd.set_oom_kills_at_start(oom_kills());
    let child = exec::ChildPlan::build(req);
    let pid = match exec::fork_exec(&child, null.as_raw_fd(), out_w, err_w, status_tx) {
        Ok(pid) => pid,
        Err(e) => {
            cmd.abort();
            close(out_w);
            close(err_w);
            return undo((code::SPAWN, format!("fork: {e}")));
        }
    };
    close(out_w);
    close(err_w);
    drop(null);
    cmd.set_pid(pid);
    let _ = conn.send_json(ty::STARTED, &serde_json::json!({ "pid": pid }));
    crate::log!("a detached command started ({} running)", state.cmds.running());
    // The connection is an attach from the first byte.
    let mut rd = match cmd.open_log() {
        Ok(file) => LogReader::new(file),
        Err(e) => {
            crate::log!("a detached command's log cannot be read back ({})", e.kind());
            return Ok(());
        }
    };
    follow(conn, reader, &cmd, &mut rd).map_err(io_error("the log"))
}

/// The command's directory made under the commands' directory, its `start`
/// written and its `log` made (root's, `0600`), through no symlink. An id
/// that has a directory already is one the table does not know: refused as used.
fn place(id: &str, started_ms: u64, seq: u64) -> Result<(OwnedFd, File), Refused> {
    let cmds = open_cmd_dir(true).map_err(io_error("the commands' directory"))?;
    let name = CString::new(id.as_bytes()).map_err(|_| (code::BAD_REQUEST, "the id holds a NUL".to_string()))?;
    if unsafe { libc::mkdirat(cmds.as_raw_fd(), name.as_ptr(), 0o700) } < 0 {
        let e = io::Error::last_os_error();
        return Err(if e.kind() == io::ErrorKind::AlreadyExists {
            (code::BAD_REQUEST, "the id is that of a command this guest already has".to_string())
        } else {
            (code::IO_ERROR, format!("the command's directory: {}", e.kind()))
        });
    }
    let dir = open_dir_in(cmds.as_raw_fd(), &name).map_err(io_error("the command's directory"))?;
    let start = serde_json::to_vec(&Start { started_ms, seq }).map_err(|_| (code::IO_ERROR, "json".to_string()))?;
    create_in(dir.as_raw_fd(), START, &start, 0o600).map_err(io_error("the start file"))?;
    let log = open_beneath(dir.as_raw_fd(), LOG, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC, 0o600)
        .map_err(io_error("the log file"))?;
    Ok((dir, File::from(log)))
}

/// A pipe's reader: its bytes to the writer, then its end. The pipe is the
/// thread's; a thread that could not be started closes it.
fn reader_thread(pipe: RawFd, stream: u8, tx: SyncSender<Chunk>) -> io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .spawn(move || {
            let mut file = unsafe { File::from_raw_fd(pipe) };
            let mut buf = vec![0u8; frame::DATA_MAX];
            loop {
                let n = match file.read(&mut buf) {
                    Ok(n) => n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                };
                if n == 0 || tx.send(Chunk::Bytes(stream, buf[..n].to_vec())).is_err() {
                    break;
                }
            }
            let _ = tx.send(Chunk::End(stream));
        })
        .inspect_err(|_| {
            close(pipe);
        })
}

/// What the one writer does with what the pipes' readers send, until both
/// streams have ended (or `next` stops): the records in order; at the cap `on_cap` is called; a disk without room or a failed write ends the
/// *logging*, and the chunks go on being taken, so a pipe is never left full
/// under the process that fills it. `write` puts a chunk in the log and gives
/// its outcome with the log's counts, or `None` when the log takes no more. `what` names the
/// log's owner for the console ("the daemon's"), `who` the process that goes on ("the daemon").
fn pump(
    cmd: &Cmd,
    mut next: impl FnMut() -> Option<Chunk>,
    what: &str,
    who: &str,
    on_cap: impl Fn(),
    mut write: impl FnMut(u8, &[u8]) -> Option<(io::Result<Outcome>, u64, u64)>,
) {
    let mut ended = [false; 2];
    while !(ended[0] && ended[1]) {
        let Some(chunk) = next() else { break };
        match chunk {
            Chunk::Wake => {}
            Chunk::End(s) => ended[usize::from(s == STDERR)] = true,
            Chunk::Bytes(s, bytes) => {
                let Some((outcome, out_bytes, file_len)) = write(s, &bytes) else { continue };
                match outcome {
                    Ok(Outcome::Wrote) => {
                        cmd.progress(out_bytes, file_len);
                        cmd.notify();
                    }
                    Ok(Outcome::Capped) => {
                        cmd.progress(out_bytes, file_len);
                        cmd.notify();
                        on_cap();
                    }
                    Ok(Outcome::Full) => {
                        crate::log!("{what} log: the workspace has no room; logging stopped, {who} goes on")
                    }
                    Ok(Outcome::Stopped) => {}
                    Err(e) => {
                        crate::log!("{what} log: a write failed ({}); logging stopped, {what} process goes on", e.kind())
                    }
                }
            }
        }
    }
}

/// How long after a `SIGKILL`ed detached command is reaped its output pipes
/// are still read before the command ends anyway (a process that left its
/// group may hold them open). Must stay well under the broker's `KILL_END_WAIT` (10 s).
const KILL_GRACE: Duration = Duration::from_secs(1);

/// How often a `SIGKILL`ed command whose main process is not yet reaped checks
/// the reaper's channel while its pipes stay quiet.
const REAP_POLL: Duration = Duration::from_millis(20);

/// Clears [`Cmd`]'s wake sender when [`writer_thread`] stops taking chunks.
struct ClearKillWake<'a>(&'a Cmd);

impl Drop for ClearKillWake<'_> {
    fn drop(&mut self) {
        self.0.clear_kill_wake();
    }
}

/// The one writer of a command's log: the records in order, the cap, a disk
/// without room. When both streams have ended and the reaper has spoken — or
/// after [`KILL_GRACE`] once a `SIGKILL` has been sent to the command's group
/// and the reaper has given the main process's status — the log is put on the
/// disk and the exit file written over it; then every follower is woken and
/// told.
fn writer_thread(cmd: Arc<Cmd>, mut log: Writer, dir: OwnedFd, rx: Receiver<Chunk>, status: Receiver<i32>) {
    let clear_wake = ClearKillWake(&cmd);
    let mut reaped: Option<i32> = None;
    let mut deadline: Option<Instant> = None;
    pump(
        &cmd,
        || loop {
            if let Some(end) = deadline {
                let left = end.checked_duration_since(Instant::now())?;
                if left.is_zero() {
                    return None;
                }
                return match rx.recv_timeout(left) {
                    Ok(Chunk::Wake) => continue,
                    Ok(chunk) => Some(chunk),
                    Err(_) => None,
                };
            }
            if cmd.is_killed() {
                if reaped.is_none() {
                    match status.try_recv() {
                        Ok(st) => reaped = Some(st),
                        Err(TryRecvError::Disconnected) => {
                            return match rx.recv() {
                                Ok(Chunk::Wake) => continue,
                                Ok(chunk) => Some(chunk),
                                Err(_) => None,
                            };
                        }
                        Err(TryRecvError::Empty) => {}
                    }
                }
                if reaped.is_some() {
                    deadline = Some(Instant::now() + KILL_GRACE);
                    continue;
                }
                match rx.recv_timeout(REAP_POLL) {
                    Ok(Chunk::Wake) => continue,
                    Ok(chunk) => return Some(chunk),
                    Err(RecvTimeoutError::Timeout) => continue,
                    Err(RecvTimeoutError::Disconnected) => return None,
                }
            }
            match rx.recv() {
                Ok(Chunk::Wake) => continue,
                Ok(chunk) => return Some(chunk),
                Err(_) => return None,
            }
        },
        "a detached command's",
        "the command",
        || crate::log!("a detached command's log reached its cap of {LOG_MAX} bytes; logging stopped, the command goes on"),
        |s, b| {
            let r = log.write(s, b);
            Some((r, log.out_bytes(), log.file_len()))
        },
    );
    drop(clear_wake);
    drop(rx);
    let status = reaped.unwrap_or_else(|| status.recv().unwrap_or(0));
    // The command's end: whether the guest's OOM killer killed while it ran is read now.
    let oom = cmd.oom_while_it_ran();
    // Under one lock with the halt, from the look at its flag to the rename:
    // an exit written after this point was so before the halt said its word,
    // or is not written at all.
    let _exits = EXIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if cmd.is_aborted() || is_halting() {
        return;
    }
    let mut full = log.log_full();
    if let Err(e) = log.sync() {
        // The log is not on the disk whole: its end is not written over it,
        // or an exit would be seen before its output. This boot's table has
        // the end; the next boot finds the command lost.
        if cmdlog::is_disk_full(&e) {
            full = true;
        }
        crate::log!("a detached command's log not put on the disk ({}); no exit is written, and the next boot finds it lost", e.kind());
        drop(_exits);
        cmd.finish(end_of(status, log.capped(), full, oom), true);
        return;
    }
    let exit = end_of(status, log.capped(), full, oom);
    match write_exit(dir.as_raw_fd(), &exit) {
        Ok(()) => {}
        Err(e) => crate::log!("a detached command's exit file not written ({}); the next boot finds it lost", e.kind()),
    }
    drop(_exits);
    cmd.finish(exit, true);
    crate::log!("a detached command ended{}", if log.capped() { " (at its log's cap)" } else if oom { " (the guest was out of memory)" } else { "" });
}

/// The end of a command the reaper has spoken for, with the log's and the memory's marks.
fn end_of(status: i32, capped: bool, log_full: bool, oom: bool) -> Exit {
    let mut exit = Exit::from_status(status, capped, log_full, now_ms());
    exit.oom = oom.then_some(true);
    exit
}

// ---------------------------------------------------------------- the boot daemon

/// The daemon's output, as the agent keeps it: a [`Cmd`] of its own, outside the
/// table (it is no command: not listed, not waited for, not signalled, never
/// pruned), read through the same `attach` as a command's log under the reserved
/// id [`DAEMON_ID`]. Set once, when the daemon's log is made.
static DAEMON: OnceLock<Arc<Cmd>> = OnceLock::new();

/// The daemon's log, if this boot made one.
pub fn daemon() -> Option<Arc<Cmd>> {
    DAEMON.get().cloned()
}

/// `.sb/daemon`: the daemon's directory beside the commands', through `/work`'s
/// descriptor and under no symlink; made when it is not there.
fn open_daemon_dir(work: RawFd) -> io::Result<OwnedFd> {
    loop {
        match open_beneath(work, c".sb/daemon", libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC, 0) {
            Ok(fd) => return Ok(fd),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let rc = unsafe { libc::mkdirat(work, c".sb/daemon".as_ptr(), 0o700) };
                if rc < 0 {
                    let e = io::Error::last_os_error();
                    if e.kind() != io::ErrorKind::AlreadyExists {
                        return Err(e);
                    }
                }
            }
            Err(e) => return Err(e),
        }
    }
}

/// What the daemon's fork is given to keep its output: the writing ends of
/// its two pipes (the parent's copies close when this is dropped), and the
/// channel its status is passed on by.
pub(crate) struct DaemonPipes {
    pub out_w: OwnedFd,
    pub err_w: OwnedFd,
    pub ended: SyncSender<i32>,
}

/// The daemon's log for this boot, **fresh**: the last boot's is replaced
/// before it is opened. Its two readers and its one writer are started, and the
/// pipes' writing ends are for the fork.
pub(crate) fn daemon_log() -> io::Result<DaemonPipes> {
    let work = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY).open("/work")?;
    let work = OwnedFd::from(work);
    let (pipes, cmd) = daemon_log_under(work.as_raw_fd())?;
    let _ = DAEMON.set(cmd);
    Ok(pipes)
}

/// [`daemon_log`] under a workspace's directory descriptor.
fn daemon_log_under(work: RawFd) -> io::Result<(DaemonPipes, Arc<Cmd>)> {
    let dir = open_daemon_dir(work)?;
    match rustix::fs::unlinkat(&dir, LOG, rustix::fs::AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => {}
        Err(e) => return Err(e.into()),
    }
    let log = File::from(open_beneath(
        dir.as_raw_fd(),
        LOG,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0o600,
    )?);
    daemon_log_in(dir, log)
}

fn daemon_log_in(dir: OwnedFd, log: File) -> io::Result<(DaemonPipes, Arc<Cmd>)> {
    let cmd = Arc::new(Cmd::new(DAEMON_ID, now_ms(), true));
    cmd.set_dir(dir);
    let (out_r, out_w) = exec::pipe()?;
    let (out_r, out_w) = unsafe { (OwnedFd::from_raw_fd(out_r), OwnedFd::from_raw_fd(out_w)) };
    let (err_r, err_w) = exec::pipe()?;
    let (err_r, err_w) = unsafe { (OwnedFd::from_raw_fd(err_r), OwnedFd::from_raw_fd(err_w)) };
    let (tx, rx) = sync_channel::<Chunk>(8);
    let (ended, status) = sync_channel::<i32>(1);
    let (drained_tx, drained) = sync_channel::<()>(1);
    // The log is shared by its two threads: the one that takes the output and the one
    // that ends it at the daemon's exit, after which nothing more is written.
    let shared = Arc::new(Mutex::new((Writer::new(log), false)));
    let (kept, mine) = (Arc::clone(&cmd), Arc::clone(&shared));
    std::thread::Builder::new().spawn(move || daemon_writer(kept, mine, rx, drained_tx))?;
    let kept = Arc::clone(&cmd);
    std::thread::Builder::new().spawn(move || daemon_end(kept, shared, status, drained))?;
    // A reader owns its pipe from the call, and closes it if its thread cannot start.
    reader_thread(out_r.into_raw_fd(), STDOUT, tx.clone())?;
    reader_thread(err_r.into_raw_fd(), STDERR, tx)?;
    Ok((DaemonPipes { out_w, err_w, ended }, cmd))
}

/// How long after the daemon's exit the output it wrote before is still taken from the pipes.
const DAEMON_GRACE: std::time::Duration = std::time::Duration::from_millis(500);

/// The daemon's log, and whether its end has closed it.
type DaemonWriter = Mutex<(Writer, bool)>;

/// The one writer of the daemon's log: as a command's, but the cap and a disk
/// without room end the *logging* only, the daemon is not touched. It takes the
/// pipes to their ends, whatever the daemon has done: after the daemon's exit
/// ([`daemon_end`]) what a process it left behind writes is dropped, so that one
/// is never blocked or sent SIGPIPE.
fn daemon_writer(cmd: Arc<Cmd>, log: Arc<DaemonWriter>, rx: Receiver<Chunk>, drained: SyncSender<()>) {
    pump(
        &cmd,
        || rx.recv().ok(),
        "the daemon's",
        "the daemon",
        || crate::log!("the daemon's log reached its cap of {LOG_MAX} bytes; logging stopped, the daemon goes on"),
        |s, b| {
            let mut g = log.lock().unwrap_or_else(|e| e.into_inner());
            if g.1 {
                return None;
            }
            let r = g.0.write(s, b);
            Some((r, g.0.out_bytes(), g.0.file_len()))
        },
    );
    let _ = drained.try_send(());
}

/// The daemon's end: when the reaper gives its status (not when the pipes close: a
/// process it started may hold them), the log is given a moment to take what the
/// daemon had written, then closed, and the exit is the log's last word.
fn daemon_end(cmd: Arc<Cmd>, log: Arc<DaemonWriter>, status: Receiver<i32>, drained: Receiver<()>) {
    let exit = match status.recv() {
        Ok(status) => Exit::from_status(status, false, false, now_ms()),
        Err(_) => Exit::lost(now_ms()),
    };
    let _ = drained.recv_timeout(DAEMON_GRACE);
    {
        let mut g = log.lock().unwrap_or_else(|e| e.into_inner());
        g.1 = true;
        // A record the writer put in the log under this lock may not have been published
        // yet (it does so after letting the lock go): it is, before the exit is.
        cmd.progress(g.0.out_bytes(), g.0.file_len());
        let _ = g.0.sync();
    }
    cmd.finish(exit, false);
}

// ---------------------------------------------------------------- following

/// A follower's wake-up: a pipe the writer writes a byte to.
fn wake_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0i32; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// Follows the log on the connection from where the reader stands: what is
/// committed, then what comes as it comes, then the exit; or the host's
/// going, which ends nothing. A follower wakes on the writer, never by
/// looking at the file again and again.
fn follow(conn: &Arc<Conn>, reader: &mut Stream, cmd: &Arc<Cmd>, rd: &mut LogReader) -> io::Result<()> {
    let (wake_r, wake_w) = wake_pipe()?;
    cmd.register(wake_w.as_raw_fd());
    let followed = follow_loop(conn, reader, cmd, rd, wake_r.as_raw_fd());
    cmd.unregister(wake_w.as_raw_fd());
    followed
}

enum Waited {
    /// The log grew, or the command ended.
    Woken,
    /// The host sent a frame: nothing is looked for here, and it is dropped.
    Host,
}

fn follow_loop(conn: &Arc<Conn>, reader: &mut Stream, cmd: &Arc<Cmd>, rd: &mut LogReader, wake: RawFd) -> io::Result<()> {
    let mut held: Vec<u8> = Vec::with_capacity(frame::DATA_MAX);
    let mut stream: Option<u8> = None;
    loop {
        let limit = cmd.limit()?;
        let mut torn = false;
        loop {
            match rd.next_record(limit)? {
                Next::Record(s, bytes) => {
                    // Records of one stream go together into a frame, up to
                    // a data frame's worth: a log of small records is not a
                    // frame a byte.
                    if stream != Some(s) || held.len() + bytes.len() > frame::DATA_MAX {
                        send_held(conn, stream, &mut held)?;
                        stream = Some(s);
                    }
                    held.extend_from_slice(bytes);
                }
                Next::Wait => break,
                Next::Torn => {
                    torn = true;
                    break;
                }
            }
        }
        send_held(conn, stream, &mut held)?;
        if let Some(exit) = cmd.exit() {
            // Finished: the length is final. It is read again, as the log
            // may have grown after the top of this turn read it.
            if torn || rd.pos() >= cmd.limit()? {
                return conn.send_json(ty::EXIT, &exit).map(|_| ());
            }
            continue;
        }
        match wait_on(reader, wake) {
            Some(Waited::Woken) | Some(Waited::Host) => {}
            None => return Ok(()), // the host is gone: nothing ends
        }
    }
}

/// Sends what is held as one frame of its stream.
fn send_held(conn: &Arc<Conn>, stream: Option<u8>, held: &mut Vec<u8>) -> io::Result<()> {
    if held.is_empty() {
        return Ok(());
    }
    let sent = conn.send(frame_type(stream.unwrap_or(STDOUT)), held);
    held.clear();
    sent
}

/// The frame a record's stream goes out as.
fn frame_type(stream: u8) -> u8 {
    if stream == STDERR {
        ty::STDERR
    } else {
        ty::STDOUT
    }
}

/// Waits for the log to grow or the command to end (a byte on the wake
/// pipe), or for the host: a frame, which is dropped, or its going, which
/// is `None`.
fn wait_on(reader: &mut Stream, wake: RawFd) -> Option<Waited> {
    let mut fds = [
        libc::pollfd { fd: reader.as_fd().as_raw_fd(), events: libc::POLLIN, revents: 0 },
        libc::pollfd { fd: wake, events: libc::POLLIN, revents: 0 },
    ];
    loop {
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
        if rc >= 0 {
            break;
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return None;
        }
    }
    if fds[1].revents != 0 {
        drain(wake);
        return Some(Waited::Woken);
    }
    if fds[0].revents != 0 {
        return match read_frame(reader) {
            Ok(Some(_)) => Some(Waited::Host),
            Ok(None) | Err(()) => None,
        };
    }
    Some(Waited::Woken)
}

/// Empties the wake pipe.
fn drain(fd: RawFd) {
    let mut b = [0u8; 256];
    loop {
        if unsafe { libc::read(fd, b.as_mut_ptr() as *mut _, b.len()) } <= 0 {
            break;
        }
    }
}

fn close(fd: RawFd) {
    unsafe {
        libc::close(fd);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmdlog::{header, Next};
    use hostside_proto::frame::Found;
    use std::os::fd::IntoRawFd;
    use std::os::unix::fs::{FileExt, PermissionsExt};

    /// The halt flag is process-wide and, in the guest, never cleared. A test
    /// that needs a writer to write its exit holds this for reading; the one
    /// that sets the flag holds it for writing and clears the flag before it
    /// lets go, so neither sees the other's state.
    static HALT_STATE: std::sync::RwLock<()> = std::sync::RwLock::new(());

    #[test]
    fn reading_a_fifo_refuses_without_waiting_for_a_writer() {
        let dir = std::env::temp_dir().join(format!("hostside-cmd-fifo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        rustix::fs::mkfifoat(rustix::fs::CWD, dir.join("fifo"), rustix::fs::Mode::from_raw_mode(0o600)).unwrap();
        let parent = File::open(&dir).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            tx.send(read_in(parent.as_raw_fd(), c"fifo").unwrap_err().raw_os_error()).unwrap();
        });
        assert_eq!(rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap(), Some(libc::EINVAL));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn fifo_command_log_is_refused_by_all_readers() {
        let (path, dir) = scratch();
        std::fs::write(path.join("start"), serde_json::to_vec(&Start { started_ms: 1, seq: 1 }).unwrap()).unwrap();
        rustix::fs::mkfifoat(&dir, "log", rustix::fs::Mode::from_raw_mode(0o600)).unwrap();
        let mut receivers = Vec::new();
        for action in 0..4 {
            let fd = dir.try_clone().unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let error = match action {
                    0 => { let cmd = Cmd::new("test", 1, false); cmd.set_dir(fd); cmd.log_size().unwrap_err() }
                    1 => { let cmd = Cmd::new("test", 1, false); cmd.set_dir(fd); cmd.open_log().unwrap_err() }
                    2 => load_in(fd.as_raw_fd(), false).err().expect("read-only log must be refused"),
                    _ => load_in(fd.as_raw_fd(), true).err().expect("writable log must be refused"),
                };
                let _ = tx.send(error.raw_os_error());
            });
            receivers.push(rx);
        }
        let results: Vec<_> = receivers.into_iter().map(|rx| rx.recv_timeout(std::time::Duration::from_secs(1))).collect();
        assert_eq!(results, vec![Ok(Some(libc::EINVAL)); 4]);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn fifo_daemon_log_is_replaced_without_waiting() {
        let (path, work) = scratch();
        std::fs::create_dir_all(path.join(".sb/daemon")).unwrap();
        let daemon_dir = File::open(path.join(".sb/daemon")).unwrap();
        rustix::fs::mkfifoat(&daemon_dir, "log", rustix::fs::Mode::from_raw_mode(0o600)).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || { let _ = tx.send(daemon_log_under(work.as_raw_fd())); });
        let (pipes, _cmd) = rx.recv_timeout(std::time::Duration::from_secs(1)).expect("daemon log open blocked").unwrap();
        assert!(std::fs::metadata(path.join(".sb/daemon/log")).unwrap().is_file());
        drop(pipes);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn the_exit_forms() {
        let e = Exit::from_status(0 << 8, false, false, 1000);
        assert_eq!(serde_json::to_string(&e).unwrap(), r#"{"exit_code":0,"code":0,"ended_ms":1000}"#);
        let e = Exit::from_status(7 << 8, false, false, 1000);
        assert_eq!(serde_json::to_string(&e).unwrap(), r#"{"exit_code":7,"code":7,"ended_ms":1000}"#);
        let e = Exit::from_status(libc::SIGKILL, true, false, 1000);
        assert_eq!(serde_json::to_string(&e).unwrap(), r#"{"exit_code":137,"signal":"SIGKILL","ended_ms":1000,"capped":true}"#);
        let e = Exit::from_status(libc::SIGTERM, false, true, 1000);
        assert_eq!(serde_json::to_string(&e).unwrap(), r#"{"exit_code":143,"signal":"SIGTERM","ended_ms":1000,"log_full":true}"#);
        let e = Exit::from_status(libc::SIGKILL, true, true, 1000);
        assert_eq!(serde_json::to_string(&e).unwrap(), r#"{"exit_code":137,"signal":"SIGKILL","ended_ms":1000,"capped":true,"log_full":true}"#);
        let e = Exit::lost(1000);
        assert_eq!(serde_json::to_string(&e).unwrap(), r#"{"exit_code":null,"lost":true,"ended_ms":1000}"#);
        assert!(e.is_lost());
        let e = Exit::from_status(0x7f, false, false, 1000); // stopped: neither an exit nor a signal
        assert_eq!(
            serde_json::to_string(&e).unwrap(),
            r#"{"exit_code":null,"error":"spawn","message":"the command ended without a status","ended_ms":1000}"#
        );
        let mut e = end_of(libc::SIGKILL, false, true, true);
        assert!(e.ended_ms > 1_700_000_000_000, "the end is now");
        e.ended_ms = 1000;
        assert_eq!(serde_json::to_string(&e).unwrap(), r#"{"exit_code":137,"signal":"SIGKILL","ended_ms":1000,"log_full":true,"oom":true}"#);
        assert_eq!(end_of(0, false, false, false).oom, None, "no oom when the count did not rise");
        // Every form reads back, with its fields.
        for text in [
            r#"{"exit_code":0,"code":0,"ended_ms":1}"#,
            r#"{"exit_code":137,"signal":"SIGKILL","ended_ms":1,"capped":true}"#,
            r#"{"exit_code":null,"error":"spawn","message":"fork: again","ended_ms":1}"#,
            r#"{"exit_code":null,"lost":true,"ended_ms":1}"#,
            r#"{"exit_code":137,"signal":"SIGKILL","ended_ms":1,"oom":true}"#,
        ] {
            let e: Exit = serde_json::from_str(text).unwrap();
            assert_eq!(serde_json::to_string(&e).unwrap(), text);
        }
        assert!(serde_json::from_str::<Exit>(r#"{"code":0}"#).is_err(), "exit_code is in every exit");
        assert_eq!(serde_json::to_string(&Start { started_ms: 5, seq: 7 }).unwrap(), r#"{"started_ms":5,"seq":7}"#);
        let st: Start = serde_json::from_str(r#"{"started_ms":5}"#).unwrap();
        assert_eq!(st, Start { started_ms: 5, seq: 0 }, "a start of before there were numbers");
    }

    #[test]
    fn the_requests() {
        let a: Attach = serde_json::from_str(r#"{"id":"b1","offset":12}"#).unwrap();
        assert_eq!(a, Attach { id: "b1".into(), offset: Some(12), tail: None });
        let a: Attach = serde_json::from_str(r#"{"id":"b1","tail":0}"#).unwrap();
        assert_eq!((a.offset, a.tail), (None, Some(0)));
        let a: Attach = serde_json::from_str(r#"{"id":"b1"}"#).unwrap();
        assert_eq!((a.offset, a.tail), (None, None));
        assert!(serde_json::from_str::<Attach>(r#"{"offset":1}"#).is_err(), "the id is required");
        assert!(serde_json::from_str::<Attach>(r#"{"id":"b1","offset":-1}"#).is_err());
        assert!(serde_json::from_str::<Attach>(r#"{"id":"b1","offset":"1"}"#).is_err());
        let k: CmdKill = serde_json::from_str(r#"{"id":"b1"}"#).unwrap();
        assert_eq!((k.id, k.signal), ("b1".into(), String::new()));
        let k: CmdKill = serde_json::from_str(r#"{"id":"b1","signal":"SIGTERM"}"#).unwrap();
        assert_eq!(k.signal, "SIGTERM");
        let f: CmdForget = serde_json::from_str(r#"{"id":"b1"}"#).unwrap();
        assert_eq!(f.id, "b1");
        assert!(serde_json::from_str::<CmdForget>(r#"{}"#).is_err());
        let w: Wait = serde_json::from_str(r#"{"id":"b1"}"#).unwrap();
        assert_eq!(w.id, "b1");
        assert!(serde_json::from_str::<Wait>(r#"{}"#).is_err(), "the id is required");
        assert!(serde_json::from_str::<Wait>(r#"{"id":1}"#).is_err());
    }

    #[test]
    fn the_oom_count_of_a_vmstat() {
        let text = "nr_free_pages 123456\n\nnuma_hit 1\noom_kill 0\n\npgmajfault 12\n";
        assert_eq!(oom_kills_of(text), Some(0));
        assert_eq!(oom_kills_of("oom_kill 7\n"), Some(7));
        assert_eq!(oom_kills_of("oom_kill_bad 7\n"), None, "another counter is not it");
        assert_eq!(oom_kills_of(""), None);
        assert_eq!(oom_kills_of("oom_kill x\n"), None);
        // This host's own: a Linux has the counter.
        let here = oom_kills();
        assert!(here.is_some(), "this host's /proc/vmstat has oom_kill");
    }

    #[test]
    fn the_answer_bodies() {
        let a = Attached { offset: 5, size: 10, running: true };
        assert_eq!(serde_json::to_string(&a).unwrap(), r#"{"offset":5,"size":10,"running":true}"#);
        let e = Exit::lost(9);
        let list = CmdList {
            cmds: vec![
                Entry { id: "b2".into(), running: true, pid: Some(42), started_ms: 20, bytes: 6, exit: None },
                Entry { id: "b1".into(), running: false, pid: None, started_ms: 10, bytes: 0, exit: Some(e.clone()) },
            ],
        };
        assert_eq!(
            serde_json::to_string(&list).unwrap(),
            r#"{"cmds":[{"id":"b2","running":true,"pid":42,"started_ms":20,"bytes":6,"exit":null},{"id":"b1","running":false,"pid":null,"started_ms":10,"bytes":0,"exit":{"exit_code":null,"lost":true,"ended_ms":9}}]}"#
        );
        assert_eq!(serde_json::json!({ "running": false }).to_string(), r#"{"running":false}"#);
    }

    #[test]
    fn a_table_reserves_its_ids_and_prunes_the_old() {
        let reg = Registry::new();
        let running: Vec<Arc<Cmd>> = (0..RUNNING_MAX).map(|i| reg.reserve(&format!("r{i}"), 100 + i as u64).unwrap()).collect();
        assert_eq!(reg.running(), RUNNING_MAX);
        assert_eq!(reg.reserve("r0", 999).err(), Some(Why::Used));
        assert_eq!(reg.reserve("one-more", 999).err(), Some(Why::TooMany));
        assert_eq!(reg.len(), RUNNING_MAX);
        reg.unreserve("r0");
        assert_eq!(reg.len(), RUNNING_MAX - 1);
        assert!(reg.get("r0").is_none());
        assert!(reg.reserve("r0", 999).is_ok(), "an undone reservation frees its id");
        // One ends: another may start.
        running[1].finish(Exit::from_status(0, false, false, 5), false);
        assert_eq!(reg.running(), RUNNING_MAX - 1);
        assert!(reg.reserve("one-more", 999).is_ok());

        // Sixty-four most recent are kept: the oldest finished go first, a running one never.
        let reg = Registry::new();
        for i in 0..80u64 {
            let cmd = reg.insert(&format!("f{i}"), i, i);
            if i != 3 {
                cmd.finish(Exit::from_status(0, false, false, i), false);
            }
        }
        let pruned = reg.prune(KEEP);
        assert_eq!(reg.len(), 65, "64 and the running one, which is never taken");
        assert_eq!(pruned.len(), 15, "80, 64 kept, and the running one that is never taken");
        assert_eq!(pruned.first().unwrap().id(), "f0", "the oldest finished first");
        assert_eq!(pruned.last().unwrap().id(), "f15");
        assert!(pruned.iter().all(|c| c.id() != "f3"));
        let all = reg.all();
        assert_eq!(all.len(), 65);
        assert_eq!(all[0].id(), "f79", "newest first");
        assert_eq!(all.last().unwrap().id(), "f3", "the running one is the oldest kept");
        assert!(reg.prune(KEEP + 1).is_empty());
    }

    #[test]
    fn the_logs_are_pruned_by_size_too() {
        // Finished logs past a bound in bytes go, the oldest first; a running one stays, whatever its size.
        let (path, dir) = scratch();
        let reg = Registry::new();
        let mut cmds = Vec::new();
        for (i, size) in [10u64, 20, 30, 40, 50, 1].iter().enumerate() {
            let id = format!("s{i}");
            make_cmd_in(&path, &id, 100 + i as u64, Some(&vec![b'x'; *size as usize]), Some(&Exit::from_status(0, false, false, 1)));
            let cmd = reg.insert(&id, 100 + i as u64, i as u64 + 1);
            cmd.set_dir(open_dir_in(dir.as_raw_fd(), &CString::new(id.as_str()).unwrap()).unwrap());
            cmd.finish(Exit::from_status(0, false, false, 1), false);
            assert_eq!(cmd.log_size().unwrap(), *size);
            cmds.push(cmd);
        }
        // The last is running and large (its log will be capped at 16 MiB one day): never taken.
        reg.set_next_seq(7); // as the boot's scan leaves it: one past the highest loaded
        let running = reg.reserve("running", 999).unwrap();
        make_cmd_in(&path, "running", 999, Some(&vec![b'r'; 500]), None);
        running.set_dir(open_dir_in(dir.as_raw_fd(), &CString::new("running").unwrap()).unwrap());
        assert_eq!(running.log_size().unwrap(), 500);
        // Newest first: running (skipped, whatever its 500 bytes), s5 (1), s4 (50), s3 (40), s2 (30), s1 (20), s0 (10).
        // Kept while the bytes of the kept stay within the bound: 1, 51, 91, 121, 141; s0 would make 151 > 150: s0 goes.
        let pruned = reg.prune_with(KEEP, 150);
        assert_eq!(pruned.iter().map(|c| c.id()).collect::<Vec<_>>(), ["s0"], "the oldest, and only the one past the bound");
        assert_eq!(reg.len(), 6);
        assert!(reg.get("running").is_some());
        // A tighter bound takes more, the oldest first, never the running one.
        let pruned = reg.prune_with(KEEP, 100);
        assert_eq!(pruned.iter().map(|c| c.id()).collect::<Vec<_>>(), ["s1", "s2"], "s0 is gone already");
        assert_eq!(reg.all().iter().map(|c| c.id()).collect::<Vec<_>>(), ["running", "s5", "s4", "s3"]);
        // At the spec's bound nothing here goes by size; the count still rules.
        let pruned = reg.prune_with(2, LOGS_MAX);
        assert_eq!(pruned.iter().map(|c| c.id()).collect::<Vec<_>>(), ["s3", "s4"]);
        assert_eq!(reg.all().iter().map(|c| c.id()).collect::<Vec<_>>(), ["running", "s5"]);
        // A command's end prunes too: `running` (500 bytes) ends, and with the bound at 560 the
        // newest two (501 bytes) are kept and every older one goes, though s3 be 40 bytes.
        reg.set_logs_max(560);
        running.finish(Exit::from_status(0, false, false, 1), true);
        assert_eq!(reg.all().iter().map(|c| c.id()).collect::<Vec<_>>(), ["running", "s5"]);
        std::fs::remove_dir_all(&path).unwrap();

        // What is kept is the newest, whole: with a (100), b (60), c (1) newest first and 150 bytes,
        // a is kept, and b and c go: c is older than the first one past the bound, be it 1 byte.
        let (path, dir) = scratch();
        let reg = Registry::new();
        for (i, (id, size)) in [("a", 100usize), ("b", 60), ("c", 1)].iter().enumerate() {
            make_cmd_in(&path, id, 30 - i as u64, Some(&vec![b'x'; *size]), Some(&Exit::from_status(0, false, false, 1)));
            let cmd = reg.insert(id, 30 - i as u64, 3 - i as u64); // a the newest
            cmd.set_dir(open_dir_in(dir.as_raw_fd(), &CString::new(*id).unwrap()).unwrap());
            cmd.finish(Exit::from_status(0, false, false, 1), false);
        }
        let pruned = reg.prune_with(KEEP, 150);
        assert_eq!(pruned.iter().map(|c| c.id()).collect::<Vec<_>>(), ["c", "b"], "the oldest first, both of them");
        assert_eq!(reg.all().iter().map(|c| c.id()).collect::<Vec<_>>(), ["a"]);
        std::fs::remove_dir_all(&path).unwrap();
    }

    /// `wait_for` under a limit, on a thread of its own.
    fn waiting(conn: Arc<Conn>, reader: Stream, cmd: Arc<Cmd>) -> Result<(), Refused> {
        within(20, move || {
            let mut reader = reader;
            wait_for(&conn, &mut reader, &cmd)
        })
    }

    /// `wait_for` on a thread, as a follower would be: joined under a limit.
    fn waiter_thread(conn: Arc<Conn>, reader: Stream, cmd: Arc<Cmd>) -> std::thread::JoinHandle<Result<(), Refused>> {
        std::thread::spawn(move || {
            let mut reader = reader;
            wait_for(&conn, &mut reader, &cmd)
        })
    }

    /// Whether the host's side has a frame to read now (without waiting).
    fn readable(host: &Stream) -> bool {
        let mut fds = [libc::pollfd { fd: host.as_fd().as_raw_fd(), events: libc::POLLIN, revents: 0 }];
        unsafe { libc::poll(fds.as_mut_ptr(), 1, 0) > 0 }
    }

    /// The exit a frame carried.
    fn exit_of(frame: &(u8, Vec<u8>)) -> Exit {
        assert_eq!(frame.0, ty::EXIT);
        serde_json::from_slice(&frame.1).unwrap()
    }

    #[test]
    fn a_wait_is_answered_the_exit_and_nothing_else() {
        // Finished: at once.
        let reg = Registry::new();
        let done = reg.reserve("done", 1).unwrap();
        let first = Exit::from_status(3 << 8, false, false, 7);
        done.finish(first.clone(), false);
        let (conn, reader, host) = pair();
        waiting(Arc::clone(&conn), reader, Arc::clone(&done)).unwrap();
        conn.close();
        let got = frames(host);
        assert_eq!(got.len(), 1);
        assert_eq!(exit_of(&got[0]), first);

        // Running: the answer comes when the command ends, and no output before it.
        let running = reg.reserve("running", 2).unwrap();
        let (conn, reader, host) = pair();
        let conn2 = Arc::clone(&conn);
        let waiter = waiter_thread(conn2, reader, Arc::clone(&running));
        std::thread::sleep(std::time::Duration::from_millis(150));
        assert!(!readable(&host), "nothing before the end");
        running.progress(6, 11); // output of its own: a wait carries none
        running.notify();
        assert!(!readable(&host), "still nothing: output is not a wait's to carry");
        let end = end_of(libc::SIGTERM, true, false, true);
        running.finish(end.clone(), false);
        joined(waiter).unwrap();
        conn.close();
        let got = frames(host);
        assert_eq!(got.len(), 1, "the exit, and no output frame");
        assert_eq!(exit_of(&got[0]), end);
        assert!(running.waiters.lock().unwrap().is_empty(), "the waiter took its pipe away");

        // The host gone before the end: the wait ends, the command does not.
        let live = reg.reserve("live", 3).unwrap();
        let (conn, reader, host) = pair();
        let conn2 = Arc::clone(&conn);
        let waiter = waiter_thread(conn2, reader, Arc::clone(&live));
        std::thread::sleep(std::time::Duration::from_millis(100));
        drop(host);
        joined(waiter).unwrap();
        assert!(!live.is_finished(), "nothing ended");
        assert!(live.waiters.lock().unwrap().is_empty());
        conn.close();
    }

    /// A scratch directory under /tmp, and its path (the test removes it).
    fn scratch() -> (std::path::PathBuf, OwnedFd) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static N: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!("hostside-agent-cmddir-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        std::fs::create_dir(&path).unwrap();
        let fd = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY).open(&path).unwrap();
        (path, OwnedFd::from(fd))
    }

    /// A scratch file under /tmp, unlinked at once: the test's for as long as it holds it.
    fn temp() -> File {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static N: AtomicUsize = AtomicUsize::new(0);
        let name = format!("/tmp/hostside-agent-cmdfile-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst));
        let f = std::fs::OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(&name).unwrap();
        std::fs::remove_file(&name).unwrap();
        f
    }

    fn log_of(parts: &[(u8, &[u8])]) -> Vec<u8> {
        let mut v = Vec::new();
        for (s, b) in parts {
            v.extend_from_slice(&header(*s, b.len()));
            v.extend_from_slice(b);
        }
        v
    }

    /// A command's directory as an earlier boot left it.
    fn make_cmd_in(cmds: &std::path::Path, id: &str, started_ms: u64, log: Option<&[u8]>, exit: Option<&Exit>) {
        let dir = cmds.join(id);
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("start"), serde_json::to_vec(&Start { started_ms, seq: 0 }).unwrap()).unwrap();
        if let Some(log) = log {
            std::fs::write(dir.join("log"), log).unwrap();
        }
        if let Some(exit) = exit {
            std::fs::write(dir.join("exit"), serde_json::to_vec(exit).unwrap()).unwrap();
        }
    }

    #[test]
    fn a_boot_keeps_finishes_and_prunes() {
        let (path, cmds) = scratch();
        let whole = log_of(&[(STDOUT, b"hello\n"), (STDERR, b"oops")]);
        let mut torn = log_of(&[(STDOUT, b"whole")]);
        torn.extend_from_slice(&header(STDERR, 100));
        torn.extend_from_slice(b"cut");
        make_cmd_in(&path, "fin1", 100, Some(&whole), Some(&Exit::from_status(0 << 8, false, false, 150)));
        make_cmd_in(&path, "lost1", 200, Some(&torn), None);
        make_cmd_in(&path, "nolog", 300, None, None);
        std::fs::create_dir(path.join("never")).unwrap();
        make_cmd_in(&path, "Bad_id", 400, None, None);
        std::fs::write(path.join("stray"), b"x").unwrap();

        let reg = Registry::new();
        let kept = scan_in(cmds.as_raw_fd(), true, &reg).unwrap();
        assert_eq!(kept, (3, 2, 0, 1), "three kept, two lost, one never started");
        let all = reg.all();
        let ids: Vec<&str> = all.iter().map(|c| c.id()).collect();
        assert_eq!(ids, ["nolog", "lost1", "fin1"], "newest first");
        assert!(all.iter().all(|c| !c.live() && c.is_finished()));
        let lost1 = reg.get("lost1").unwrap();
        let exit = lost1.exit().unwrap();
        assert!(exit.is_lost());
        assert_eq!(serde_json::to_value(&exit).unwrap(), serde_json::json!({"exit_code": null, "lost": true, "ended_ms": exit.ended_ms}));
        assert!(exit.ended_ms > 1_700_000_000_000, "the wall clock, in ms");
        // The lost log was cut back to its last whole record, and its counts are known.
        assert_eq!(std::fs::read(path.join("lost1/log")).unwrap(), log_of(&[(STDOUT, b"whole")]));
        assert_eq!(lost1.bytes().unwrap(), 5);
        assert_eq!(lost1.limit().unwrap(), 10);
        let on_disk: Exit = serde_json::from_slice(&std::fs::read(path.join("lost1/exit")).unwrap()).unwrap();
        assert_eq!(on_disk, exit, "the lost end is in the file, as the table has it");
        assert!(!path.join("lost1/exit.tmp").exists());
        // A lost command without a log: nothing to read, still lost.
        assert_eq!(reg.get("nolog").unwrap().bytes().unwrap(), 0);
        assert!(reg.get("nolog").unwrap().exit().unwrap().is_lost());
        // A finished one's counts come from its log, read once.
        let fin1 = reg.get("fin1").unwrap();
        assert_eq!((fin1.bytes().unwrap(), fin1.limit().unwrap()), (10, 20));
        assert_eq!(fin1.pid(), None, "of an earlier boot");
        // Not a command's, or never started: the first left alone, the second removed.
        assert!(path.join("Bad_id/start").exists());
        assert!(path.join("stray").exists());
        assert!(!path.join("never").exists());
        assert!(reg.get("Bad_id").is_none());

        // Read-only: the same, written nowhere.
        std::fs::create_dir(path.join("never")).unwrap();
        std::fs::remove_file(path.join("lost1/exit")).unwrap();
        std::fs::write(path.join("lost1/log"), &torn).unwrap();
        let reg = Registry::new();
        let kept = scan_in(cmds.as_raw_fd(), false, &reg).unwrap();
        assert_eq!(kept, (3, 2, 0, 1));
        assert!(reg.get("lost1").unwrap().exit().unwrap().is_lost());
        assert_eq!(std::fs::read(path.join("lost1/log")).unwrap(), torn, "nothing written on a read-only disk");
        assert!(!path.join("lost1/exit").exists());
        assert!(path.join("never").exists(), "nothing removed either");

        // Past KEEP, the oldest finished are pruned, their directories removed.
        // These carry numbers, and a clock that ran backwards (1000+i is below the 200 and 300 of above).
        for i in 0..70u64 {
            let dir = path.join(format!("p{i}"));
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join("start"), serde_json::to_vec(&Start { started_ms: 1000 + i, seq: 10 + i }).unwrap()).unwrap();
            std::fs::write(dir.join("exit"), serde_json::to_vec(&Exit::from_status(0 << 8, false, false, 1)).unwrap()).unwrap();
        }
        let reg = Registry::new();
        let kept = scan_in(cmds.as_raw_fd(), true, &reg).unwrap();
        assert_eq!(kept, (KEEP, 2, 9, 1), "64 kept; 9 pruned: the three of before and the six oldest of these");
        assert!(reg.get("fin1").is_none() && reg.get("lost1").is_none() && reg.get("nolog").is_none());
        assert!(!path.join("fin1").exists() && !path.join("lost1").exists() && !path.join("nolog").exists());
        assert!(path.join("p6").exists() && !path.join("p5").exists(), "p0 to p5 went; p6, the 64th, stays");
        // The numbers go on from the highest kept: a command of this boot is the newest, whatever the clock says.
        let reg = Registry::new();
        scan_in(cmds.as_raw_fd(), true, &reg).unwrap();
        let new = reg.reserve("new", 5).unwrap(); // the clock went backwards: 5 is below them all
        assert_eq!(new.seq(), 10 + 69 + 1);
        assert_eq!(reg.all()[0].id(), "new");
        let pruned = reg.prune(KEEP);
        assert_eq!(pruned[0].id(), "p6", "the oldest by number goes first, not the one with the smallest clock");
        assert!(!pruned.iter().any(|c| c.id() == "new"));
        std::fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn an_exit_file_is_whole_and_replaces_the_old() {
        let (path, dir) = scratch();
        std::fs::write(path.join("exit.tmp"), b"half a json").unwrap();
        write_exit(dir.as_raw_fd(), &Exit::lost(1)).unwrap();
        assert_eq!(std::fs::read(path.join("exit")).unwrap(), br#"{"exit_code":null,"lost":true,"ended_ms":1}"#);
        assert!(!path.join("exit.tmp").exists());
        write_exit(dir.as_raw_fd(), &Exit::from_status(3 << 8, false, false, 2)).unwrap();
        assert_eq!(std::fs::read(path.join("exit")).unwrap(), br#"{"exit_code":3,"code":3,"ended_ms":2}"#);
        // A command's directory is removed with the agent's files in it, and nowhere else.
        let cmds = scratch();
        make_cmd_in(&cmds.0, "gone", 1, Some(b"\x01\0\0\0\0"), Some(&Exit::lost(1)));
        let name = CString::new("gone").unwrap();
        remove_in(cmds.1.as_raw_fd(), &name).unwrap();
        assert!(!cmds.0.join("gone").exists());
        remove_in(cmds.1.as_raw_fd(), &name).unwrap();
        std::fs::write(cmds.0.join("odd"), b"file").unwrap();
        remove_in(cmds.1.as_raw_fd(), &CString::new("odd").unwrap()).unwrap();
        assert!(cmds.0.join("odd").exists(), "not a directory: left alone");
        std::fs::remove_dir_all(&path).unwrap();
        std::fs::remove_dir_all(&cmds.0).unwrap();
    }

    /// A pair of sockets as the agent and the host have them.
    fn pair() -> (Arc<Conn>, Stream, Stream) {
        // Close-on-exec: `Stream::pair` sets it, so a process another test starts (the daemon
        // test's `sleep 5`) does not inherit the host's end, and the host's going is seen.
        let (agent, host) = Stream::pair().unwrap();
        let (conn, reader) = Conn::new(agent).unwrap();
        (conn, reader, host)
    }

    /// The frames from the host's side, to its end (the exit, or a close).
    fn frames(mut from: Stream) -> Vec<(u8, Vec<u8>)> {
        let mut out = Vec::new();
        while let Ok(Found::Frame(t, p)) = frame::read(&mut from).unwrap() {
            let end = t == ty::EXIT;
            out.push((t, p));
            if end {
                break;
            }
        }
        out
    }

    /// The host reads as the agent writes (a socket's buffer is small): every
    /// frame to the exit, from a thread of its own.
    fn reading(host: Stream) -> std::thread::JoinHandle<Vec<(u8, Vec<u8>)>> {
        std::thread::spawn(move || frames(host))
    }

    /// The next frame from the host's side.
    fn one(mut from: Stream) -> (u8, Vec<u8>) {
        match frame::read(&mut from).unwrap() {
            Ok(Found::Frame(t, p)) => (t, p),
            _ => panic!("no frame"),
        }
    }

    /// `what` on a thread of its own, under a limit: a wait that never ends
    /// fails the test, it does not hang it.
    fn within<T: Send + 'static>(secs: u64, what: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(what());
        });
        match rx.recv_timeout(std::time::Duration::from_secs(secs)) {
            Ok(t) => t,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => panic!("not done within {secs} s"),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => panic!("the thread ended without an answer (a panic in it?)"),
        }
    }

    /// A thread's end, under a limit.
    fn joined<T: Send + 'static>(handle: std::thread::JoinHandle<T>) -> T {
        within(20, move || handle.join().expect("a thread panicked"))
    }

    /// `follow` under a limit, on a thread of its own.
    fn following(conn: Arc<Conn>, mut reader: Stream, cmd: Arc<Cmd>, mut rd: LogReader) -> io::Result<()> {
        within(20, move || follow(&conn, &mut reader, &cmd, &mut rd))
    }

    /// A log written as a command would, by a thread of its own.
    fn written(cmd: Arc<Cmd>, file: &File, steps: Vec<(u8, &'static [u8])>, status: i32, pause: std::time::Duration) -> std::thread::JoinHandle<()> {
        let mut w = Writer::new(file.try_clone().unwrap());
        std::thread::spawn(move || {
            for (s, b) in steps {
                w.write(s, b).unwrap();
                cmd.progress(w.out_bytes(), w.file_len());
                cmd.notify();
                std::thread::sleep(pause);
            }
            cmd.finish(Exit::from_status(status, w.capped(), false, 7), false);
        })
    }

    #[test]
    fn a_follower_streams_and_ends_with_the_exit() {
        let (conn, reader, host) = pair();
        let reg = Registry::new();
        let cmd = reg.reserve("t", 1).unwrap();
        let file = temp();
        let writer = written(Arc::clone(&cmd), &file, vec![(STDOUT, b"hello\n"), (STDERR, b"oops"), (STDOUT, b"bye")], 3 << 8, std::time::Duration::from_millis(30));
        let rd = LogReader::new(file.try_clone().unwrap());
        following(Arc::clone(&conn), reader, Arc::clone(&cmd), rd).unwrap();
        conn.close();
        joined(writer);
        let got = frames(host);
        assert_eq!(
            got,
            vec![
                (ty::STDOUT, b"hello\n".to_vec()),
                (ty::STDERR, b"oops".to_vec()),
                (ty::STDOUT, b"bye".to_vec()),
                (ty::EXIT, br#"{"exit_code":3,"code":3,"ended_ms":7}"#.to_vec()),
            ]
        );
        assert!(cmd.waiters.lock().unwrap().is_empty(), "the follower took its wake pipe with it");
    }

    #[test]
    fn a_follower_from_inside_a_record_and_over_many_small_ones() {
        let (conn, reader, host) = pair();
        let reg = Registry::new();
        let cmd = reg.reserve("t", 1).unwrap();
        let file = temp();
        let small: Vec<(u8, &'static [u8])> = (0..2000)
            .map(|i| if i % 2 == 0 { (STDOUT, b"." as &'static [u8]) } else { (STDERR, b"," as &'static [u8]) })
            .collect();
        let writer = written(Arc::clone(&cmd), &file, vec![(STDOUT, b"hello\n"), (STDERR, b"world"), (STDOUT, b"!")], 0, std::time::Duration::from_millis(0));
        writer.join().unwrap();
        // Offset 7: inside the second record ("world"): "orld", then "!".
        let mut rd = LogReader::new(file.try_clone().unwrap());
        let found = rd.locate(7, cmd.limit().unwrap()).unwrap();
        assert_eq!(found.mid, Some((STDERR, 4)));
        rd.start_mid(STDERR, 4, found.file_pos);
        following(conn, reader, Arc::clone(&cmd), rd).unwrap();
        assert_eq!(frames(host), vec![(ty::STDERR, b"orld".to_vec()), (ty::STDOUT, b"!".to_vec()), (ty::EXIT, br#"{"exit_code":0,"code":0,"ended_ms":7}"#.to_vec())]);

        // Many one-byte records of one stream go into frames of up to 64 KiB: not a frame a byte.
        let (conn, reader, host) = pair();
        let cmd = reg.reserve("t2", 2).unwrap();
        let file = temp();
        let same: Vec<(u8, &'static [u8])> = (0..2000).map(|_| (STDERR, b"," as &'static [u8])).collect();
        let writer = written(Arc::clone(&cmd), &file, same, 0, std::time::Duration::from_millis(0));
        writer.join().unwrap(); // all there before the follower starts: the coalescing is seen whole
        let host = reading(host);
        let rd = LogReader::new(file.try_clone().unwrap());
        following(conn, reader, Arc::clone(&cmd), rd).unwrap();
        let got = joined(host);
        assert_eq!(got, vec![(ty::STDERR, vec![b','; 2000]), (ty::EXIT, br#"{"exit_code":0,"code":0,"ended_ms":7}"#.to_vec())], "one frame of 2000 bytes, and the exit");

        // Records of alternating streams are a frame each, as the stream changes at every one
        // (and a follower that catches a writer sends what it has: never holding output back).
        let (conn, reader, host) = pair();
        let cmd = reg.reserve("t3", 3).unwrap();
        let file = temp();
        let writer = written(Arc::clone(&cmd), &file, small, 0, std::time::Duration::from_millis(0));
        let host = reading(host);
        let rd = LogReader::new(file.try_clone().unwrap());
        following(conn, reader, Arc::clone(&cmd), rd).unwrap();
        joined(writer);
        let got = joined(host);
        assert_eq!(got.len(), 2001, "2000 records, a frame each, and the exit");
        let n: usize = got[..2000].iter().map(|(_, p)| p.len()).sum();
        assert_eq!(n, 2000);
        assert_eq!(got[2000].0, ty::EXIT);
        assert!(got[..2000].windows(2).all(|w| w[0].0 != w[1].0));
    }

    #[test]
    fn a_follower_ends_nothing_when_the_host_goes() {
        let (conn, reader, host) = pair();
        let reg = Registry::new();
        let cmd = reg.reserve("t", 1).unwrap();
        let file = temp();
        // The command goes on writing after the host has gone.
        let steps: Vec<(u8, &'static [u8])> = vec![(STDOUT, b"first"), (STDOUT, b"second"), (STDOUT, b"third")];
        // The next record is two seconds off: a follower that waited for it would take about
        // that long, so under a second is the host's going waking it, with headroom for load.
        let writer = written(Arc::clone(&cmd), &file, steps, 0, std::time::Duration::from_secs(2));
        let followed = Arc::clone(&cmd);
        let rd = LogReader::new(file.try_clone().unwrap());
        let peek = host.try_clone().unwrap();
        let follower = std::thread::spawn(move || {
            let (mut reader, mut rd) = (reader, rd);
            follow(&conn, &mut reader, &followed, &mut rd).unwrap();
        });
        assert_eq!(one(peek), (ty::STDOUT, b"first".to_vec()));
        drop(host); // the host closes the connection: the follower ends, the command does not
        let t = std::time::Instant::now();
        joined(follower);
        assert!(t.elapsed() < std::time::Duration::from_secs(1), "woken at once by the host's going, not by the next record: {:?}", t.elapsed());
        joined(writer);
        assert_eq!(cmd.bytes().unwrap(), 16, "the writer went on to the end");
        assert!(cmd.is_finished());
        assert!(cmd.waiters.lock().unwrap().is_empty());
    }

    #[test]
    fn a_frame_from_the_host_is_dropped_and_the_following_goes_on() {
        let (conn, reader, mut host) = pair();
        // A host read that waits for ever fails the test, it does not hang it.
        let limit = std::time::Duration::from_secs(10);
        std::os::unix::net::UnixStream::from(host.as_fd().try_clone_to_owned().unwrap()).set_read_timeout(Some(limit)).unwrap();
        // The follower's end, to see what it has not yet read.
        let unread = reader.try_clone().unwrap();
        let reg = Registry::new();
        let cmd = reg.reserve("t", 1).unwrap();
        let file = temp();
        let mut w = Writer::new(file.try_clone().unwrap());
        let mut write = |b: &[u8]| {
            w.write(STDOUT, b).unwrap();
            cmd.progress(w.out_bytes(), w.file_len());
            cmd.notify();
        };
        write(b"a");
        let rd = LogReader::new(file.try_clone().unwrap());
        let followed = Arc::clone(&cmd);
        let follower = std::thread::spawn(move || {
            let (mut reader, mut rd) = (reader, rd);
            follow(&conn, &mut reader, &followed, &mut rd).unwrap();
        });
        // "b" is written only after the host has "a" and has sent its frame: the two are
        // never read together, however late the follower runs (HS-266).
        assert!(matches!(frame::read(&mut host).unwrap(), Ok(Found::Frame(ty::STDOUT, p)) if p == b"a"));
        frame::write(&mut host, ty::STDIN, b"ignored").unwrap();
        // "b" comes after the follower has taken that frame.
        let until = std::time::Instant::now() + limit;
        while rustix::io::ioctl_fionread(unread.as_fd()).unwrap() > 0 {
            assert!(std::time::Instant::now() < until, "the follower did not read the host's frame in {limit:?}");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        // Closed here, so a follower that ends is seen by the host as an end.
        drop(unread);
        write(b"b");
        cmd.finish(Exit::from_status(0, false, false, 7), false);
        assert_eq!(frames(host), vec![(ty::STDOUT, b"b".to_vec()), (ty::EXIT, br#"{"exit_code":0,"code":0,"ended_ms":7}"#.to_vec())]);
        joined(follower);
    }

    #[test]
    fn a_signal_before_the_pid_is_kept_for_it() {
        let reg = Registry::new();
        let old = reg.insert("old", 1, 0);
        assert!(!old.signal(libc::SIGKILL), "of an earlier boot: its pid is nobody's now");
        old.finish(Exit::lost(1), false);
        let live = reg.reserve("live", 2).unwrap();
        assert!(live.signal(libc::SIGTERM), "running, its pid not yet known: answered running, and the signal kept");
        assert!(live.signal(libc::SIGKILL), "a later one replaces it");
        // No process group has this number: the kernel's pids stay below it (pid_max).
        live.set_pid(4_194_304);
        {
            let inner = live.inner.lock().unwrap();
            assert_eq!((inner.pid, inner.signal_pending), (Some(4_194_304), None), "delivered at once, once the pid is known");
        }
        live.finish(Exit::lost(3), false);
        assert!(!live.signal(libc::SIGKILL));
        assert_eq!(reg.running(), 0);
    }

    fn file_of(bytes: &[u8]) -> File {
        let f = temp();
        f.write_all_at(bytes, 0).unwrap();
        f
    }

    fn scan_all(rd: &mut LogReader) -> (Vec<(u8, Vec<u8>)>, Next<'static>) {
        let mut out = Vec::new();
        loop {
            match rd.next_record(u64::MAX).unwrap() {
                Next::Record(s, b) => out.push((s, b.to_vec())),
                Next::Wait => return (out, Next::Wait),
                Next::Torn => return (out, Next::Torn),
            }
        }
    }

    /// A command end to end, as the agent keeps it, short of the fork (the
    /// child takes a uid, which only root may give: the guest proof has
    /// that part): a real child of the test's, the two readers, the writer,
    /// the status from the one that waits for it (the reaper's part), the
    /// exit file, a follower.
    #[test]
    fn a_command_is_kept_end_to_end() {
        let _not_halting = HALT_STATE.read().unwrap_or_else(|e| e.into_inner());
        assert!(!is_halting(), "the halt flag is set: a writer would leave no exit");
        let (path, dir) = scratch();
        let reg = Registry::new();
        let cmd = reg.reserve("e2e", 1).unwrap();
        cmd.set_dir(dir.try_clone().unwrap());
        create_in(dir.as_raw_fd(), START, &serde_json::to_vec(&Start { started_ms: 1, seq: cmd.seq() }).unwrap(), 0o600).unwrap();
        let log = File::from(open_beneath(dir.as_raw_fd(), LOG, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC, 0o600).unwrap());
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "echo out; echo err >&2; exit 3"])
            .current_dir("/tmp")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let out_r = child.stdout.take().unwrap().into_raw_fd();
        let err_r = child.stderr.take().unwrap().into_raw_fd();
        let (tx, rx) = cmd.channel();
        let (status_tx, status_rx) = sync_channel::<i32>(1);
        let kept = Arc::clone(&cmd);
        let writer = std::thread::Builder::new()
            .spawn(move || writer_thread(kept, Writer::new(log), dir, rx, status_rx))
            .unwrap();
        reader_thread(out_r, STDOUT, tx.clone()).unwrap();
        reader_thread(err_r, STDERR, tx).unwrap();
        // The reaper's part: the one that waits hands the status on.
        let reaper = std::thread::spawn(move || {
            use std::os::unix::process::ExitStatusExt;
            let status = child.wait().unwrap();
            let _ = status_tx.send(if let Some(sig) = status.signal() { sig } else { status.code().unwrap_or(0) << 8 });
        });
        // A follower from the first byte.
        let (conn, reader, host) = pair();
        let host = reading(host);
        let rd = LogReader::new(cmd.open_log().unwrap());
        following(Arc::clone(&conn), reader, Arc::clone(&cmd), rd).unwrap();
        conn.close();
        let got = joined(host);
        joined(writer);
        joined(reaper);
        let mut streams: Vec<(u8, Vec<u8>)> = got[..got.len() - 1].iter().map(|(t, p)| (*t, p.clone())).collect();
        streams.sort();
        assert_eq!(streams, vec![(ty::STDOUT, b"out\n".to_vec()), (ty::STDERR, b"err\n".to_vec())]);
        let exit: Exit = serde_json::from_slice(&got.last().unwrap().1).unwrap();
        assert_eq!((exit.exit_code, exit.code, exit.capped, exit.log_full), (Some(3), Some(3), None, None));
        assert!(exit.ended_ms > 1_700_000_000_000);
        assert_eq!(cmd.exit().as_ref(), Some(&exit));
        assert!(cmd.is_finished());
        // The log is the two records, the exit file the end, the start file the start: all on the disk.
        let log = std::fs::read(path.join("log")).unwrap();
        let mut l = LogReader::new(file_of(&log));
        let (recs, _) = scan_all(&mut l);
        assert_eq!(recs.len(), 2);
        assert_eq!(cmd.bytes().unwrap(), 8);
        assert_eq!(cmd.limit().unwrap(), log.len() as u64);
        let on_disk: Exit = serde_json::from_slice(&std::fs::read(path.join("exit")).unwrap()).unwrap();
        assert_eq!(on_disk, exit);
        assert!(!path.join("exit.tmp").exists());
        let start: Start = serde_json::from_slice(&std::fs::read(path.join("start")).unwrap()).unwrap();
        assert_eq!(start, Start { started_ms: 1, seq: cmd.seq() });
        let md = std::fs::metadata(path.join("log")).unwrap();
        assert_eq!(md.permissions().mode() & 0o777, 0o600);
        std::fs::remove_dir_all(&path).unwrap();
    }
    #[test]
    fn detached_command_continues_after_log_cap() {
        let _not_halting = HALT_STATE.read().unwrap_or_else(|e| e.into_inner());
        let (path, dir) = scratch();
        let cmd = Registry::new().reserve("cap", 1).unwrap();
        cmd.set_dir(dir.try_clone().unwrap());
        let log = File::from(open_beneath(dir.as_raw_fd(), LOG, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC, 0o600).unwrap());
        use std::os::unix::process::CommandExt;
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "head -c 100000 /dev/zero; echo continued > marker; exit 0"])
            .current_dir(&path).process_group(0).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().unwrap();
        cmd.set_pid(child.id().try_into().unwrap());
        let out = child.stdout.take().unwrap().into_raw_fd();
        let err = child.stderr.take().unwrap().into_raw_fd();
        let (tx, rx) = sync_channel::<Chunk>(8);
        let (status_tx, status_rx) = sync_channel::<i32>(1);
        let kept = Arc::clone(&cmd);
        let writer = std::thread::spawn(move || writer_thread(kept, Writer::with_cap(log, 128), dir, rx, status_rx));
        reader_thread(out, STDOUT, tx.clone()).unwrap();
        reader_thread(err, STDERR, tx).unwrap();
        let status = child.wait().unwrap();
        use std::os::unix::process::ExitStatusExt;
        status_tx.send(status.into_raw()).unwrap();
        joined(writer);
        assert_eq!(std::fs::read_to_string(path.join("marker")).unwrap(), "continued\n");
        let exit = cmd.exit().unwrap();
        assert_eq!((exit.exit_code, exit.capped), (Some(0), Some(true)));
        assert_eq!(cmd.bytes().unwrap(), 128);
        let disk: Exit = serde_json::from_slice(&std::fs::read(path.join("exit")).unwrap()).unwrap();
        assert_eq!(disk, exit);
        std::fs::remove_dir_all(path).unwrap();
    }

    /// Kills a test's escaped holder process on drop so a panic never leaks one.
    struct KillHolder(Option<i32>);

    impl KillHolder {
        fn arm(&mut self, pid: i32) {
            self.0 = Some(pid);
        }

        fn kill_now(&mut self) {
            if let Some(raw) = self.0.take() {
                if let Some(pid) = rustix::process::Pid::from_raw(raw) {
                    let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
                    let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
                }
            }
        }
    }

    impl Drop for KillHolder {
        fn drop(&mut self) {
            self.kill_now();
        }
    }

    fn holder_alive(raw: i32) -> bool {
        rustix::process::Pid::from_raw(raw)
            .map(|pid| rustix::process::test_kill_process(pid).is_ok())
            .unwrap_or(false)
    }

    fn wait_pid_file(path: &std::path::Path) -> i32 {
        let limit = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::time::Instant::now() < limit {
            if let Ok(text) = std::fs::read_to_string(path) {
                if let Ok(pid) = text.trim().parse::<i32>() {
                    return pid;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("holder pid file did not appear at {}", path.display());
    }

    #[test]
    fn killed_command_with_setsid_holder_ends_with_its_own_exit_code() {
        let _not_halting = HALT_STATE.read().unwrap_or_else(|e| e.into_inner());
        let (path, dir) = scratch();
        let mut holder = KillHolder(None);
        let cmd = Registry::new().reserve("setsid-exited", 1).unwrap();
        cmd.set_dir(dir.try_clone().unwrap());
        create_in(dir.as_raw_fd(), START, &serde_json::to_vec(&Start { started_ms: 1, seq: cmd.seq() }).unwrap(), 0o600).unwrap();
        let log = File::from(open_beneath(dir.as_raw_fd(), LOG, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC, 0o600).unwrap());
        use std::os::unix::process::{CommandExt, ExitStatusExt};
        let mut child = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                "setsid sh -c 'echo $$ > holder.tmp && mv holder.tmp holder.pid; exec sleep 60' </dev/null 2>/dev/null & \
                 while [ ! -f holder.pid ]; do sleep 0.01; done; echo before; exit 0",
            ])
            .current_dir(&path)
            .process_group(0)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        cmd.set_pid(child.id().try_into().unwrap());
        let out_r = child.stdout.take().unwrap().into_raw_fd();
        let err_r = child.stderr.take().unwrap().into_raw_fd();
        let (tx, rx) = cmd.channel();
        let (status_tx, status_rx) = sync_channel::<i32>(1);
        let kept = Arc::clone(&cmd);
        let writer = std::thread::spawn(move || writer_thread(kept, Writer::new(log), dir, rx, status_rx));
        reader_thread(out_r, STDOUT, tx.clone()).unwrap();
        reader_thread(err_r, STDERR, tx).unwrap();
        let status = child.wait().unwrap();
        status_tx.send(status.into_raw()).unwrap();
        let holder_pid = wait_pid_file(&path.join("holder.pid"));
        holder.arm(holder_pid);
        assert!(holder_alive(holder_pid), "holder must be alive before kill");
        assert!(!cmd.is_finished(), "not killed yet: command stays running while stdout is held");

        let (conn, mut reader, host) = pair();
        let host_rx = reading(host);
        let mut rd = LogReader::new(cmd.open_log().unwrap());
        let conn2 = Arc::clone(&conn);
        let followed = Arc::clone(&cmd);
        let follower = std::thread::spawn(move || follow(&conn2, &mut reader, &followed, &mut rd));

        let killed_at = std::time::Instant::now();
        assert!(cmd.signal(libc::SIGKILL));
        within(4, move || follower.join().expect("follower panicked")).unwrap();
        conn.close();
        within(4, move || writer.join().expect("writer panicked"));
        assert!(killed_at.elapsed() < std::time::Duration::from_secs(4), "took too long: {:?}", killed_at.elapsed());

        // The holder was not in the command's process group and must live on.
        assert!(holder_alive(holder_pid), "setsid holder must still be alive");
        let got = joined(host_rx);
        let out: Vec<u8> = got[..got.len() - 1]
            .iter()
            .filter(|(t, _)| *t == ty::STDOUT)
            .flat_map(|(_, p)| p.clone())
            .collect();
        assert_eq!(out, b"before\n");
        let exit: Exit = serde_json::from_slice(&got.last().unwrap().1).unwrap();
        assert_eq!((exit.exit_code, exit.code, exit.signal.as_deref()), (Some(0), Some(0), None));
        assert_eq!(cmd.exit().as_ref(), Some(&exit));
        let on_disk: Exit = serde_json::from_slice(&std::fs::read(path.join("exit")).unwrap()).unwrap();
        assert_eq!(on_disk, exit);

        holder.kill_now();
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn killed_running_command_with_setsid_holder_ends_with_sigkill() {
        let _not_halting = HALT_STATE.read().unwrap_or_else(|e| e.into_inner());
        let (path, dir) = scratch();
        let mut holder = KillHolder(None);
        let cmd = Registry::new().reserve("setsid-running", 1).unwrap();
        cmd.set_dir(dir.try_clone().unwrap());
        create_in(dir.as_raw_fd(), START, &serde_json::to_vec(&Start { started_ms: 1, seq: cmd.seq() }).unwrap(), 0o600).unwrap();
        let log = File::from(open_beneath(dir.as_raw_fd(), LOG, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC, 0o600).unwrap());
        use std::os::unix::process::{CommandExt, ExitStatusExt};
        let mut child = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                "setsid sh -c 'echo $$ > holder.tmp && mv holder.tmp holder.pid; exec sleep 60' </dev/null 2>/dev/null & \
                 while [ ! -f holder.pid ]; do sleep 0.01; done; echo before; exec sleep 60",
            ])
            .current_dir(&path)
            .process_group(0)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        cmd.set_pid(child.id().try_into().unwrap());
        let out_r = child.stdout.take().unwrap().into_raw_fd();
        let err_r = child.stderr.take().unwrap().into_raw_fd();
        let (tx, rx) = cmd.channel();
        let (status_tx, status_rx) = sync_channel::<i32>(1);
        let kept = Arc::clone(&cmd);
        let writer = std::thread::spawn(move || writer_thread(kept, Writer::new(log), dir, rx, status_rx));
        reader_thread(out_r, STDOUT, tx.clone()).unwrap();
        reader_thread(err_r, STDERR, tx).unwrap();
        let reaper = std::thread::spawn(move || {
            let status = child.wait().unwrap();
            let _ = status_tx.send(status.into_raw());
        });

        let holder_pid = wait_pid_file(&path.join("holder.pid"));
        holder.arm(holder_pid);
        let wait_out = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while cmd.bytes().unwrap() < 7 && std::time::Instant::now() < wait_out {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(cmd.bytes().unwrap(), 7, "output before kill was logged");
        assert!(!cmd.is_finished(), "main process still runs");

        let (conn, mut reader, host) = pair();
        let host_rx = reading(host);
        let mut rd = LogReader::new(cmd.open_log().unwrap());
        let conn2 = Arc::clone(&conn);
        let followed = Arc::clone(&cmd);
        let follower = std::thread::spawn(move || follow(&conn2, &mut reader, &followed, &mut rd));

        let killed_at = std::time::Instant::now();
        assert!(cmd.signal(libc::SIGKILL));
        within(4, move || reaper.join().expect("reaper panicked"));
        within(4, move || follower.join().expect("follower panicked")).unwrap();
        conn.close();
        within(4, move || writer.join().expect("writer panicked"));
        assert!(killed_at.elapsed() < std::time::Duration::from_secs(4), "took too long: {:?}", killed_at.elapsed());

        assert!(holder_alive(holder_pid), "setsid holder must still be alive");
        let got = joined(host_rx);
        let out: Vec<u8> = got[..got.len() - 1]
            .iter()
            .filter(|(t, _)| *t == ty::STDOUT)
            .flat_map(|(_, p)| p.clone())
            .collect();
        assert_eq!(out, b"before\n");
        let exit: Exit = serde_json::from_slice(&got.last().unwrap().1).unwrap();
        assert_eq!((exit.exit_code, exit.code, exit.signal.as_deref()), (Some(137), None, Some("SIGKILL")));
        assert_eq!(cmd.exit().as_ref(), Some(&exit));
        let on_disk: Exit = serde_json::from_slice(&std::fs::read(path.join("exit")).unwrap()).unwrap();
        assert_eq!(on_disk, exit);

        holder.kill_now();
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn killed_command_whose_setsid_holder_writes_without_pause_ends_by_grace() {
        let _not_halting = HALT_STATE.read().unwrap_or_else(|e| e.into_inner());
        let (path, dir) = scratch();
        let mut holder = KillHolder(None);
        let cmd = Registry::new().reserve("setsid-noisy", 1).unwrap();
        cmd.set_dir(dir.try_clone().unwrap());
        create_in(dir.as_raw_fd(), START, &serde_json::to_vec(&Start { started_ms: 1, seq: cmd.seq() }).unwrap(), 0o600).unwrap();
        let log = File::from(open_beneath(dir.as_raw_fd(), LOG, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC, 0o600).unwrap());
        use std::os::unix::process::{CommandExt, ExitStatusExt};
        let mut child = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                "setsid sh -c 'echo $$ > holder.tmp && mv holder.tmp holder.pid; exec yes' </dev/null 2>/dev/null & \
                 while [ ! -f holder.pid ]; do sleep 0.01; done; exit 0",
            ])
            .current_dir(&path)
            .process_group(0)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        cmd.set_pid(child.id().try_into().unwrap());
        let out_r = child.stdout.take().unwrap().into_raw_fd();
        let err_r = child.stderr.take().unwrap().into_raw_fd();
        let (tx, rx) = cmd.channel();
        let (status_tx, status_rx) = sync_channel::<i32>(1);
        let kept = Arc::clone(&cmd);
        let writer = std::thread::spawn(move || writer_thread(kept, Writer::with_cap(log, 64 * 1024), dir, rx, status_rx));
        let out_reader = reader_thread(out_r, STDOUT, tx.clone()).unwrap();
        let err_reader = reader_thread(err_r, STDERR, tx).unwrap();

        let status = child.wait().unwrap();
        status_tx.send(status.into_raw()).unwrap();
        let holder_pid = wait_pid_file(&path.join("holder.pid"));
        holder.arm(holder_pid);
        let wait_out = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while cmd.bytes().unwrap() == 0 && std::time::Instant::now() < wait_out {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(cmd.bytes().unwrap() > 0, "holder is writing");

        let killed_at = std::time::Instant::now();
        assert!(cmd.signal(libc::SIGKILL));
        within(4, move || writer.join().expect("writer panicked"));
        let elapsed = killed_at.elapsed();
        assert!(elapsed < std::time::Duration::from_secs(4), "continuous writes put off the end: {:?}", elapsed);
        assert!(elapsed >= KILL_GRACE.saturating_sub(std::time::Duration::from_millis(50)), "ended before grace: {:?}", elapsed);

        // Once the writer drops rx, the noisy reader's next send fails and it stops and closes its pipe.
        within(4, move || out_reader.join().expect("out reader panicked"));
        within(4, move || err_reader.join().expect("err reader panicked"));
        let len_at_end = std::fs::metadata(path.join("log")).unwrap().len();
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert_eq!(std::fs::metadata(path.join("log")).unwrap().len(), len_at_end, "nothing more written after end");

        let exit = cmd.exit().unwrap();
        assert_eq!((exit.exit_code, exit.code), (Some(0), Some(0)));
        let on_disk: Exit = serde_json::from_slice(&std::fs::read(path.join("exit")).unwrap()).unwrap();
        assert_eq!(on_disk, exit);

        holder.kill_now();
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn unkilled_or_sigterm_command_with_setsid_holder_stays_running() {
        let _not_halting = HALT_STATE.read().unwrap_or_else(|e| e.into_inner());
        let (path, dir) = scratch();
        let mut holder = KillHolder(None);
        let cmd = Registry::new().reserve("setsid-sigterm", 1).unwrap();
        cmd.set_dir(dir.try_clone().unwrap());
        create_in(dir.as_raw_fd(), START, &serde_json::to_vec(&Start { started_ms: 1, seq: cmd.seq() }).unwrap(), 0o600).unwrap();
        let log = File::from(open_beneath(dir.as_raw_fd(), LOG, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC, 0o600).unwrap());
        use std::os::unix::process::{CommandExt, ExitStatusExt};
        let mut child = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                "setsid sh -c 'echo $$ > holder.tmp && mv holder.tmp holder.pid; exec sleep 60' </dev/null 2>/dev/null & \
                 while [ ! -f holder.pid ]; do sleep 0.01; done; echo before; exit 0",
            ])
            .current_dir(&path)
            .process_group(0)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        cmd.set_pid(child.id().try_into().unwrap());
        let out_r = child.stdout.take().unwrap().into_raw_fd();
        let err_r = child.stderr.take().unwrap().into_raw_fd();
        let (tx, rx) = cmd.channel();
        let (status_tx, status_rx) = sync_channel::<i32>(1);
        let kept = Arc::clone(&cmd);
        let writer = std::thread::spawn(move || writer_thread(kept, Writer::new(log), dir, rx, status_rx));
        reader_thread(out_r, STDOUT, tx.clone()).unwrap();
        reader_thread(err_r, STDERR, tx).unwrap();

        let status = child.wait().unwrap();
        status_tx.send(status.into_raw()).unwrap();
        let holder_pid = wait_pid_file(&path.join("holder.pid"));
        holder.arm(holder_pid);

        // Past KILL_GRACE without any kill: still running.
        std::thread::sleep(KILL_GRACE + std::time::Duration::from_millis(300));
        assert!(!cmd.is_finished(), "must stay running while not killed");

        // SIGTERM only (not SIGKILL): still running past KILL_GRACE.
        assert!(cmd.signal(libc::SIGTERM));
        std::thread::sleep(KILL_GRACE + std::time::Duration::from_millis(300));
        assert!(!cmd.is_finished(), "SIGTERM must not trigger the SIGKILL grace");
        assert!(holder_alive(holder_pid));

        // Once the holder goes and closes stdout, the command ends with its own exit 0.
        holder.kill_now();
        within(4, move || writer.join().expect("writer panicked"));
        let exit = cmd.exit().unwrap();
        assert_eq!((exit.exit_code, exit.code), (Some(0), Some(0)));
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn killed_command_whose_streams_close_within_grace_ends_without_delay() {
        let _not_halting = HALT_STATE.read().unwrap_or_else(|e| e.into_inner());
        let (path, dir) = scratch();
        let cmd = Registry::new().reserve("sigkill-fast", 1).unwrap();
        cmd.set_dir(dir.try_clone().unwrap());
        create_in(dir.as_raw_fd(), START, &serde_json::to_vec(&Start { started_ms: 1, seq: cmd.seq() }).unwrap(), 0o600).unwrap();
        let log = File::from(open_beneath(dir.as_raw_fd(), LOG, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC, 0o600).unwrap());
        use std::os::unix::process::{CommandExt, ExitStatusExt};
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "exec sleep 60"])
            .current_dir(&path)
            .process_group(0)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        cmd.set_pid(child.id().try_into().unwrap());
        let out_r = child.stdout.take().unwrap().into_raw_fd();
        let err_r = child.stderr.take().unwrap().into_raw_fd();
        let (tx, rx) = cmd.channel();
        let (status_tx, status_rx) = sync_channel::<i32>(1);
        let kept = Arc::clone(&cmd);
        let writer = std::thread::spawn(move || writer_thread(kept, Writer::new(log), dir, rx, status_rx));
        reader_thread(out_r, STDOUT, tx.clone()).unwrap();
        reader_thread(err_r, STDERR, tx).unwrap();
        let reaper = std::thread::spawn(move || {
            let status = child.wait().unwrap();
            let _ = status_tx.send(status.into_raw());
        });

        let killed_at = std::time::Instant::now();
        assert!(cmd.signal(libc::SIGKILL));
        within(4, move || reaper.join().expect("reaper panicked"));
        within(4, move || writer.join().expect("writer panicked"));
        assert!(killed_at.elapsed() < std::time::Duration::from_millis(700), "added grace delay when streams closed: {:?}", killed_at.elapsed());
        let exit = cmd.exit().unwrap();
        assert_eq!((exit.exit_code, exit.signal.as_deref()), (Some(137), Some("SIGKILL")));
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn the_halt_leaves_the_exit_to_the_next_boot() {
        let _alone = HALT_STATE.write().unwrap_or_else(|e| e.into_inner());
        assert!(!is_halting());
        halting();
        let set = is_halting();
        // Put back before anyone else looks: in the guest it stays set, a test process outlives this test.
        HALTING.store(false, Ordering::SeqCst);
        assert!(set, "set once, for the life of the guest");
    }

    #[test]
    fn the_locate_of_an_empty_log() {
        let (path, dir) = scratch();
        create_in(dir.as_raw_fd(), LOG, b"", 0o600).unwrap();
        let file = File::from(open_beneath(dir.as_raw_fd(), LOG, libc::O_RDONLY | libc::O_CLOEXEC, 0).unwrap());
        let mut rd = LogReader::new(file);
        assert_eq!(rd.locate(0, 0).unwrap(), crate::cmdlog::Located { file_pos: 0, offset: 0, mid: None });
        assert_eq!(rd.locate(50, 0).unwrap(), crate::cmdlog::Located { file_pos: 0, offset: 0, mid: None });
        assert_eq!(rd.next_record(0).unwrap(), Next::Wait);
        std::fs::remove_dir_all(&path).unwrap();
    }

    // ------------------------------------------------ the boot daemon (HS-58)

    /// A daemon's log over `log`, and a child writing to its pipes as the daemon would;
    /// the status goes to the writer as the exec's thread passes it on.
    fn daemon_run(dir: OwnedFd, log: File, script: &str) -> (Arc<Cmd>, std::thread::JoinHandle<i32>) {
        let (pipes, cmd) = daemon_log_in(dir, log).unwrap();
        let DaemonPipes { out_w, err_w, ended } = pipes;
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", script])
            .current_dir("/tmp")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::from(out_w))
            .stderr(std::process::Stdio::from(err_w))
            .spawn()
            .unwrap();
        let reaper = std::thread::spawn(move || {
            let st = child.wait().unwrap();
            let status = std::os::unix::process::ExitStatusExt::into_raw(st);
            let _ = ended.send(status);
            status
        });
        (cmd, reaper)
    }

    fn follow_all(cmd: &Arc<Cmd>, from: u64) -> (Vec<(u8, Vec<u8>)>, Exit) {
        let (conn, reader, host) = pair();
        let host = reading(host);
        let mut rd = LogReader::new(cmd.open_log().unwrap());
        let found = rd.locate(from, cmd.limit().unwrap()).unwrap();
        match found.mid {
            Some((stream, left)) => rd.start_mid(stream, left, found.file_pos),
            None => rd.seek(found.file_pos),
        }
        following(Arc::clone(&conn), reader, Arc::clone(cmd), rd).unwrap();
        conn.close();
        let got = joined(host);
        let exit: Exit = serde_json::from_slice(&got.last().unwrap().1).unwrap();
        let mut streams: Vec<(u8, Vec<u8>)> = got[..got.len() - 1].to_vec();
        streams.sort();
        (streams, exit)
    }

    #[test]
    fn the_daemon_s_output_is_kept_and_read_as_a_command_s() {
        let (path, dir) = scratch();
        let log = File::from(open_beneath(dir.as_raw_fd(), LOG, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC, 0o600).unwrap());
        let (cmd, reaper) = daemon_run(dir, log, "echo one; echo err >&2; echo two; exit 3");
        let (streams, exit) = follow_all(&cmd, 0);
        joined(reaper);
        assert_eq!(cmd.id(), DAEMON_ID);
        let out: Vec<u8> = streams.iter().filter(|(t, _)| *t == ty::STDOUT).flat_map(|(_, p)| p.clone()).collect();
        let err: Vec<u8> = streams.iter().filter(|(t, _)| *t == ty::STDERR).flat_map(|(_, p)| p.clone()).collect();
        assert_eq!((out, err), (b"one\ntwo\n".to_vec(), b"err\n".to_vec()));
        // Its end is a command's: the code, and neither mark of a log that stopped.
        assert_eq!((exit.exit_code, exit.code, exit.capped, exit.log_full, exit.lost), (Some(3), Some(3), None, None, None));
        assert_eq!(cmd.bytes().unwrap(), 12);
        // A tail from inside the output reads the rest, as a command's does.
        let (rest, _) = follow_all(&cmd, 9);
        let rest: Vec<u8> = rest.iter().flat_map(|(_, p)| p.clone()).collect();
        assert_eq!(rest.len(), 3);
        // Root's, and 0600.
        let md = std::fs::metadata(path.join("log")).unwrap();
        assert_eq!(md.permissions().mode() & 0o777, 0o600);
        std::fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn a_daemon_killed_by_a_signal_ends_with_it() {
        let (path, dir) = scratch();
        let log = File::from(open_beneath(dir.as_raw_fd(), LOG, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC, 0o600).unwrap());
        let (cmd, reaper) = daemon_run(dir, log, "echo before; kill -9 $$");
        let (_, exit) = follow_all(&cmd, 0);
        joined(reaper);
        assert_eq!((exit.exit_code, exit.signal.as_deref()), (Some(137), Some("SIGKILL")));
        std::fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn the_cap_ends_the_logging_and_the_daemon_goes_on() {
        let (path, dir) = scratch();
        let log = File::from(open_beneath(dir.as_raw_fd(), LOG, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC, 0o600).unwrap());
        // More than the cap, then a line and a clean end: a daemon killed at the cap, or
        // blocked on a pipe nobody reads, would not get to its end.
        let (cmd, reaper) = daemon_run(dir, log, &format!("head -c {} /dev/zero; echo after; echo after >&2; exit 0", LOG_MAX + 1_000_000));
        let status = within(60, move || joined(reaper));
        assert_eq!(status, 0, "the daemon was not stopped");
        let done = within(20, {
            let cmd = Arc::clone(&cmd);
            move || {
                while !cmd.is_finished() {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                cmd.exit().unwrap()
            }
        });
        // It is no command: its end does not say the log was capped (the daemon is not a command).
        assert_eq!((done.exit_code, done.capped, done.log_full), (Some(0), None, None));
        assert_eq!(cmd.bytes().unwrap(), LOG_MAX);
        std::fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn a_disk_without_room_ends_the_logging_and_the_daemon_goes_on() {
        let (path, dir) = scratch();
        // /dev/full: every write is ENOSPC, as a workspace without room answers.
        let full = std::fs::OpenOptions::new().write(true).open("/dev/full").unwrap();
        let (cmd, reaper) = daemon_run(dir, full, "head -c 300000 /dev/zero | tr '\\0' x; head -c 300000 /dev/zero | tr '\\0' y >&2; echo done >&2; exit 4");
        let status = within(60, move || joined(reaper));
        // Far more than a pipe holds, written after the disk was full: not killed by SIGPIPE, not stuck.
        assert!(libc::WIFEXITED(status), "the daemon was ended by a signal: {status}");
        assert_eq!(libc::WEXITSTATUS(status), 4, "the daemon ran to its end");
        within(20, {
            let cmd = Arc::clone(&cmd);
            move || while !cmd.is_finished() {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        });
        assert_eq!(cmd.exit().unwrap().exit_code, Some(4));
        assert_eq!(cmd.bytes().unwrap(), 0);
        std::fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn a_process_the_daemon_left_holding_its_output_does_not_hold_the_exit() {
        let (path, dir) = scratch();
        let log = File::from(open_beneath(dir.as_raw_fd(), LOG, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC, 0o600).unwrap());
        // `sleep 5` keeps the daemon's stdout open for five seconds after it has exited.
        let started = std::time::Instant::now();
        let (cmd, reaper) = daemon_run(dir, log, "sleep 5 & echo before; exit 3");
        let (streams, exit) = follow_all(&cmd, 0);
        assert!(started.elapsed() < std::time::Duration::from_secs(4), "the read waited for the leftover process: {:?}", started.elapsed());
        joined(reaper);
        assert_eq!(exit.exit_code, Some(3));
        assert_eq!(streams.iter().flat_map(|(_, p)| p.clone()).collect::<Vec<u8>>(), b"before\n");
        std::fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn the_log_is_fresh_at_each_start() {
        let (path, work) = scratch();
        std::fs::create_dir(path.join(".sb")).unwrap();
        let mut seen = Vec::new();
        for text in ["first", "second"] {
            let (pipes, cmd) = daemon_log_under(work.as_raw_fd()).unwrap();
            // The log is empty as it is opened, whatever the last boot left.
            seen.push(std::fs::metadata(path.join(".sb/daemon/log")).unwrap().len());
            let DaemonPipes { out_w, err_w, ended } = pipes;
            let mut child = std::process::Command::new("/bin/sh")
                .args(["-c", &format!("echo {text}")])
                .stdout(std::process::Stdio::from(out_w))
                .stderr(std::process::Stdio::from(err_w))
                .spawn()
                .unwrap();
            let st = std::os::unix::process::ExitStatusExt::into_raw(child.wait().unwrap());
            ended.send(st).unwrap();
            let (streams, _) = follow_all(&cmd, 0);
            assert_eq!(streams.len(), 1);
            assert_eq!(streams[0].1, format!("{text}\n").into_bytes());
        }
        assert_eq!(seen, vec![0, 0]);
        let md = std::fs::metadata(path.join(".sb/daemon")).unwrap();
        assert_eq!(md.permissions().mode() & 0o777, 0o700);
        std::fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn no_command_takes_the_daemon_s_id() {
        use crate::cmdline::Config;
        use crate::state::Work;
        let state = Arc::new(State::new(Config::default(), Work::Rw, std::time::Instant::now(), 1));
        let exec = hostside_proto::proto::Exec {
            argv: vec!["true".into()],
            env: Default::default(),
            cwd: hostside_proto::proto::SANDBOX.into(),
            uid: 1000,
            id: Some(DAEMON_ID.into()),
            detach: true,
        };
        let checked = exec::check(exec, None, None).unwrap();
        let (conn, mut reader, _host) = pair();
        let refused = start(&conn, &mut reader, &checked, &state).unwrap_err();
        assert_eq!(refused.0, code::BAD_REQUEST);
        assert!(refused.1.contains("reserved"), "{}", refused.1);
        assert_eq!(state.cmds.len(), 0);
        // `attach` of the reserved id is the daemon's log or nothing, never a table's command
        // (the daemon is passed in, so no global is read).
        assert!(find_cmd(&state, DAEMON_ID, None).is_none());
        let (dir_path, dir) = scratch();
        let log = File::from(open_beneath(dir.as_raw_fd(), LOG, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC, 0o600).unwrap());
        let (_pipes, daemon) = daemon_log_in(dir, log).unwrap();
        let found = find_cmd(&state, DAEMON_ID, Some(Arc::clone(&daemon))).unwrap();
        assert!(Arc::ptr_eq(&found, &daemon));
        assert!(find_cmd(&state, "c-1", Some(daemon)).is_none());
        std::fs::remove_dir_all(&dir_path).unwrap();
    }
}
